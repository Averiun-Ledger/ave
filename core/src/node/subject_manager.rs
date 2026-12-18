use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use async_trait::async_trait;
use ave_actors::{
    Actor, ActorContext, ActorError, ActorPath, ActorRef, Handler, Message,
    NotPersistentActor, PersistentActor, Response,
};
use ave_common::identity::{DigestIdentifier, HashAlgorithm, PublicKey};
use serde::{Deserialize, Serialize};
use tracing::{Span, debug, info_span};

use crate::{
    governance::{
        Governance, GovernanceMessage, GovernanceResponse, data::GovernanceData,
    },
    helpers::db::ExternalDB,
    model::event::{Ledger, Protocols, ValidationMetadata},
    node::{Node, NodeMessage, NodeResponse, SubjectData},
    subject::SubjectMetadata,
    tracker::{
        InitParamsTracker, Tracker, TrackerInit, TrackerMessage,
        TrackerResponse,
    },
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SubjectManagerMessage {
    UpGovernances {
        governance_ids: Vec<DigestIdentifier>,
        /// Whether the last shutdown was dirty: subjects reconcile
        /// only then (and once per boot, see `reconciled`).
        dirty_boot: bool,
    },
    Up {
        subject_id: DigestIdentifier,
        requester: String,
        create_ledger: Option<Box<Ledger>>,
    },
    Finish {
        subject_id: DigestIdentifier,
        requester: String,
    },
    DeleteTracker {
        subject_id: DigestIdentifier,
    },
    DeleteGovernance {
        subject_id: DigestIdentifier,
    },
    /// Whether the subject still has live requesters: a rollback
    /// must not purge shared state while someone else is using it.
    HasLiveRequesters {
        subject_id: DigestIdentifier,
    },
    NoteSuccess {
        subject_id: DigestIdentifier,
        attempt: u64,
    },
    ShouldPurge {
        subject_id: DigestIdentifier,
        attempt: u64,
    },
    /// Marks a copy attempt as started for a subject: while any
    /// attempt stays active the success record is kept, so a
    /// concurrent rollback can never drop another copy's shield.
    BeginAttempt {
        subject_id: DigestIdentifier,
        attempt: u64,
    },
    /// Marks a copy attempt as finished for a subject: with no
    /// active attempts left both the attempt set and the success
    /// record for the subject are dropped. Idempotent.
    EndAttempt {
        subject_id: DigestIdentifier,
        attempt: u64,
    },
    /// Read-only view of the last successful copy attempt, for
    /// tests proving attempt-owned rollback decisions.
    GetLastSuccess {
        subject_id: DigestIdentifier,
    },
    /// Test-only count of subjects holding a success record: proves
    /// finished copies release their entry instead of leaking it.
    GetLastSuccessLen,
    /// Test-only count of in-flight copy attempts: proves attempts
    /// open and close around every path, including rollbacks.
    GetActiveAttemptsLen,
    /// Test-only read-only view of the live requester ids for one
    /// subject: proves duplicate attempts own independent leases
    /// instead of sharing one entry.
    ListRequesters {
        subject_id: DigestIdentifier,
    },
    /// Test-only eviction of the manager entry without stopping the
    /// child: lets a test drive the preexisting-child resume path
    /// (`is_new == false`) with the actor still alive.
    #[cfg(feature = "test")]
    TestEvictEntry {
        subject_id: DigestIdentifier,
    },
}

impl Message for SubjectManagerMessage {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SubjectManagerResponse {
    Up,
    Finish,
    DeleteTracker,
    DeleteGovernance,
    HasLiveRequesters(bool),
    NoteSuccess,
    ShouldPurge(bool),
    LastSuccess(Option<u64>),
    LastSuccessLen(usize),
    ActiveAttemptsLen(usize),
    Requesters(Vec<String>),
    Ok,
}

impl Response for SubjectManagerResponse {}

#[derive(Debug, Default, Clone)]
struct SubjectEntry {
    requesters: HashSet<String>,
}

pub struct SubjectManager {
    our_key: Arc<PublicKey>,
    hash: HashAlgorithm,
    is_service: bool,
    only_clear_events: bool,
    subjects: HashMap<DigestIdentifier, SubjectEntry>,
    last_success: HashMap<DigestIdentifier, u64>,
    /// In-flight copy attempts per subject: an attempt stays here
    /// from its batch/single assignment until its flow returns,
    /// including a parked rollback. Volatile like `last_success`:
    /// a reboot starts empty and needs no persistence.
    active_attempts: HashMap<DigestIdentifier, HashSet<u64>>,
    /// Last-shutdown dirtiness, cached from `UpGovernances`
    /// (unknown reads as dirty: safe direction). Transient: this
    /// actor is not persistent, so every boot starts unknown.
    dirty_boot: Option<bool>,
    /// Subjects already reconciled this boot: booting the same
    /// subject twenty times replays once. Transient like above.
    reconciled: HashSet<DigestIdentifier>,
}

impl SubjectManager {
    pub fn new(
        our_key: Arc<PublicKey>,
        hash: HashAlgorithm,
        is_service: bool,
        only_clear_events: bool,
    ) -> Self {
        Self {
            our_key,
            hash,
            is_service,
            only_clear_events,
            subjects: HashMap::new(),
            last_success: HashMap::new(),
            active_attempts: HashMap::new(),
            dirty_boot: None,
            reconciled: HashSet::new(),
        }
    }

    /// Whether this subject must reconcile now: dirty boot and not
    /// yet reconciled this boot. Records the decision, so repeated
    /// boots replay once.
    fn needs_sync(&mut self, subject_id: &DigestIdentifier) -> bool {
        if self.dirty_boot.unwrap_or(true)
            && !self.reconciled.contains(subject_id)
        {
            self.reconciled.insert(subject_id.clone());
            return true;
        }
        false
    }

    async fn up_governances(
        &mut self,
        ctx: &mut ActorContext<Self>,
        governance_ids: Vec<DigestIdentifier>,
    ) -> Result<(), ActorError> {
        let safe_mode = if let Some(config) =
            ctx.system()
                .get_helper::<crate::system::ConfigHelper>("config")
        {
            config.safe_mode
        } else {
            return Err(ActorError::Helper {
                name: "config".to_owned(),
                reason: "Not found".to_owned(),
            });
        };

        for governance_id in governance_ids {
            let skip_reconcile = !self.needs_sync(&governance_id);
            let actor: ActorRef<Governance> = ctx
                .create_child(
                    &governance_id.to_string(),
                    Governance::initial((
                        None,
                        self.our_key.clone(),
                        self.hash,
                        self.is_service,
                        skip_reconcile,
                    )),
                )
                .await?;

            if !safe_mode {
                let Some(ext_db): Option<Arc<ExternalDB>> =
                    ctx.system().get_helper("ext_db")
                else {
                    return Err(ActorError::Helper {
                        name: "ext_db".to_owned(),
                        reason: "Not found".to_owned(),
                    });
                };
                let sink = actor.register_sink("internal", None)?;
                sink.add("ext_db", ext_db.get_sink_data())?;
            }
        }

        Ok(())
    }

    async fn up(
        &mut self,
        ctx: &mut ActorContext<Self>,
        subject_id: DigestIdentifier,
        requester: String,
        create_ledger: Option<Box<Ledger>>,
    ) -> Result<(), ActorError> {
        if let Some(entry) = self.subjects.get_mut(&subject_id) {
            entry.requesters.insert(requester);
            return Ok(());
        }

        if let Some(ledger) = create_ledger {
            let ledger = *ledger;
            let metadata = Self::metadata_from_create_ledger(&ledger)?;

            if metadata.schema_id.is_gov() {
                self.create_governance(ctx, &subject_id, metadata, ledger)
                    .await?;
                return Ok(());
            }

            self.create_tracker(ctx, &subject_id, metadata, ledger)
                .await?;
        } else {
            self.load_tracker(ctx, &subject_id).await?;
        }

        let entry = self.subjects.entry(subject_id).or_default();
        entry.requesters.insert(requester);

        Ok(())
    }

    async fn finish(
        &mut self,
        ctx: &ActorContext<Self>,
        subject_id: DigestIdentifier,
        requester: String,
    ) -> Result<(), ActorError> {
        let Some(entry) = self.subjects.get_mut(&subject_id) else {
            return Ok(());
        };

        entry.requesters.remove(&requester);

        if !entry.requesters.is_empty() {
            return Ok(());
        }

        // Drop the entry first: a missing child must not wedge an empty
        // entry here forever.
        self.subjects.remove(&subject_id);
        if let Ok(tracker) =
            ctx.get_child::<Tracker>(&subject_id.to_string()).await
        {
            tracker.ask_stop().await?;
        }

        Ok(())
    }

    async fn delete_tracker(
        &mut self,
        ctx: &mut ActorContext<Self>,
        subject_id: DigestIdentifier,
    ) -> Result<(), ActorError> {
        // Purging under live requesters orphans their `Finish`: refuse
        // and let the caller retry once the subject is idle.
        if self
            .subjects
            .get(&subject_id)
            .is_some_and(|entry| !entry.requesters.is_empty())
        {
            return Err(ActorError::Functional {
                description: format!(
                    "Can not delete tracker {subject_id} with live requesters"
                ),
            });
        }

        let mut cleanup_errors = Vec::new();

        // Purge path: the subject (ledger included) is being deleted,
        // so there is nothing to heal. Skip without marking.
        let tracker = match ctx
            .create_child(
                &subject_id.to_string(),
                Tracker::initial(InitParamsTracker {
                    data: None,
                    hash: self.hash,
                    is_service: self.is_service,
                    only_clear_events: self.only_clear_events,
                    public_key: self.our_key.clone(),
                    skip_reconcile: true,
                }),
            )
            .await
        {
            Ok(actor) => Some(actor),
            Err(ActorError::Exists { .. }) => {
                match ctx.get_child::<Tracker>(&subject_id.to_string()).await {
                    Ok(actor) => Some(actor),
                    Err(error) => {
                        cleanup_errors.push(format!("tracker lookup: {error}"));
                        None
                    }
                }
            }
            Err(error) => {
                cleanup_errors.push(format!("tracker: {error}"));
                None
            }
        };

        if let Some(tracker) = tracker {
            match tracker.ask(TrackerMessage::PurgeStorage).await {
                Ok(TrackerResponse::Ok) => {}
                Ok(other) => cleanup_errors
                    .push(format!("tracker: unexpected response {other:?}")),
                Err(error) => cleanup_errors.push(format!("tracker: {error}")),
            }

            if let Err(error) = tracker.ask_stop().await {
                cleanup_errors.push(format!("tracker stop: {error}"));
            }
        }

        self.subjects.remove(&subject_id);
        self.last_success.remove(&subject_id);
        self.active_attempts.remove(&subject_id);

        let governance_id = match ctx.get_parent::<Node>().await {
            Ok(node) => match node
                .ask(NodeMessage::GetSubjectData(subject_id.clone()))
                .await
            {
                Ok(NodeResponse::SubjectData(Some(SubjectData::Tracker {
                    governance_id,
                    ..
                }))) => Some(governance_id),
                Ok(NodeResponse::SubjectData(Some(
                    SubjectData::Governance { .. },
                ))) => {
                    cleanup_errors.push(format!(
                        "subject '{}' is governance, not tracker",
                        subject_id
                    ));
                    None
                }
                Ok(NodeResponse::SubjectData(None)) => {
                    // Already unregistered from the node (e.g. a retried
                    // deletion): nothing left to unlink, not a failure.
                    None
                }
                Ok(other) => {
                    cleanup_errors
                        .push(format!("node: unexpected response {other:?}"));
                    None
                }
                Err(error) => {
                    cleanup_errors.push(format!("node: {error}"));
                    None
                }
            },
            Err(error) => {
                cleanup_errors.push(format!("node parent: {error}"));
                None
            }
        };

        if let Some(governance_id) = governance_id {
            match ctx
                .get_child::<Governance>(&governance_id.to_string())
                .await
            {
                Ok(governance) => {
                    match governance
                        .ask(GovernanceMessage::DeleteTrackerReferences {
                            subject_id: subject_id.clone(),
                        })
                        .await
                    {
                        Ok(GovernanceResponse::Ok) => {}
                        Ok(other) => cleanup_errors.push(format!(
                            "governance: unexpected response {other:?}"
                        )),
                        Err(error) => {
                            cleanup_errors.push(format!("governance: {error}"))
                        }
                    }

                    // Notify the governance's SinkManager to remove all tracking
                    // state for this tracker.
                    let sink_manager_path = ActorPath::from(format!(
                        "/user/node/subject_manager/{}/sink_manager",
                        governance_id
                    ));
                    match ctx
                        .system()
                        .get_actor::<crate::sink::SinkManager>(&sink_manager_path)
                        .await
                    {
                        Ok(sink_manager) => {
                            if let Err(error) = sink_manager
                                .tell(crate::sink::SinkManagerMessage::RemoveSubject {
                                    subject_id: subject_id.to_string(),
                                })
                                .await
                            {
                                cleanup_errors.push(format!("sink_manager: {error}"));
                            }
                        }
                        Err(error) => {
                            cleanup_errors.push(format!("sink_manager lookup: {error}"));
                        }
                    }
                }
                Err(error) => {
                    cleanup_errors.push(format!("governance lookup: {error}"));
                }
            }
        }

        if cleanup_errors.is_empty() {
            Ok(())
        } else {
            Err(ActorError::Functional {
                description: cleanup_errors.join("; "),
            })
        }
    }

    async fn delete_governance(
        &mut self,
        ctx: &mut ActorContext<Self>,
        subject_id: DigestIdentifier,
    ) -> Result<(), ActorError> {
        // Same guard as trackers: never purge under live requesters.
        if self
            .subjects
            .get(&subject_id)
            .is_some_and(|entry| !entry.requesters.is_empty())
        {
            return Err(ActorError::Functional {
                description: format!(
                    "Can not delete governance {subject_id} with live requesters"
                ),
            });
        }

        let mut cleanup_errors = Vec::new();

        // Purge path: the subject (ledger included) is being deleted,
        // so there is nothing to heal. Skip without marking.
        let skip_reconcile = true;
        let governance = match ctx
            .create_child(
                &subject_id.to_string(),
                Governance::initial((
                    None,
                    self.our_key.clone(),
                    self.hash,
                    self.is_service,
                    skip_reconcile,
                )),
            )
            .await
        {
            Ok(actor) => Some(actor),
            Err(ActorError::Exists { .. }) => {
                match ctx.get_child::<Governance>(&subject_id.to_string()).await
                {
                    Ok(actor) => Some(actor),
                    Err(error) => {
                        cleanup_errors
                            .push(format!("governance lookup: {error}"));
                        None
                    }
                }
            }
            Err(error) => {
                cleanup_errors.push(format!("governance: {error}"));
                None
            }
        };

        if let Some(governance) = governance {
            match governance
                .ask(GovernanceMessage::DeleteGovernanceStorage)
                .await
            {
                Ok(GovernanceResponse::Ok) => {}
                Ok(other) => cleanup_errors
                    .push(format!("governance: unexpected response {other:?}")),
                Err(error) => {
                    cleanup_errors.push(format!("governance: {error}"))
                }
            }

            if let Err(error) = governance.ask_stop().await {
                cleanup_errors.push(format!("governance stop: {error}"));
            }
        }

        // Notify NodeSinkManager to remove all tracking state for this governance.
        let node_sink_manager_path =
            ActorPath::from("/user/node/node_sink_manager");
        match ctx
            .system()
            .get_actor::<crate::sink::SinkManager>(&node_sink_manager_path)
            .await
        {
            Ok(node_sink_manager) => {
                if let Err(error) = node_sink_manager
                    .tell(crate::sink::SinkManagerMessage::RemoveSubject {
                        subject_id: subject_id.to_string(),
                    })
                    .await
                {
                    cleanup_errors.push(format!("node_sink_manager: {error}"));
                }
            }
            Err(error) => {
                cleanup_errors
                    .push(format!("node_sink_manager lookup: {error}"));
            }
        }

        self.subjects.remove(&subject_id);
        self.last_success.remove(&subject_id);
        self.active_attempts.remove(&subject_id);

        if cleanup_errors.is_empty() {
            Ok(())
        } else {
            Err(ActorError::Functional {
                description: cleanup_errors.join("; "),
            })
        }
    }

    async fn load_tracker(
        &mut self,
        ctx: &mut ActorContext<Self>,
        subject_id: &DigestIdentifier,
    ) -> Result<(), ActorError> {
        let skip_reconcile = !self.needs_sync(subject_id);
        let tracker_actor: ActorRef<Tracker> = match ctx
            .create_child(
                &subject_id.to_string(),
                Tracker::initial(InitParamsTracker {
                    data: None,
                    hash: self.hash,
                    is_service: self.is_service,
                    only_clear_events: self.only_clear_events,
                    public_key: self.our_key.clone(),
                    skip_reconcile,
                }),
            )
            .await
        {
            Ok(actor) => actor,
            // A concurrent `Up` won the race: reuse the winner.
            Err(ActorError::Exists { .. }) => {
                ctx.get_child::<Tracker>(&subject_id.to_string()).await?
            }
            Err(e) => {
                // Creation failed: unmark so a retry still syncs.
                self.reconciled.remove(subject_id);
                return Err(e);
            }
        };

        self.run_tracker_sink(ctx, tracker_actor).await
    }

    async fn create_tracker(
        &self,
        ctx: &mut ActorContext<Self>,
        subject_id: &DigestIdentifier,
        metadata: crate::subject::Metadata,
        ledger: Ledger,
    ) -> Result<(), ActorError> {
        // Fresh tracker: no history to heal, the create flow writes
        // everything live. Skip without marking (future boots with
        // history decide via `needs_sync`). An existing child resumes
        // the idempotent steps below; only a new child is stopped when
        // a step fails, never a preexisting actor.
        let (tracker_actor, is_new): (ActorRef<Tracker>, bool) = match ctx
            .create_child(
                &subject_id.to_string(),
                Tracker::initial(InitParamsTracker {
                    data: Some(TrackerInit::from(&metadata)),
                    hash: self.hash,
                    is_service: self.is_service,
                    only_clear_events: self.only_clear_events,
                    public_key: self.our_key.clone(),
                    skip_reconcile: true,
                }),
            )
            .await
        {
            Ok(actor) => (actor, true),
            Err(ActorError::Exists { .. }) => (
                ctx.get_child::<Tracker>(&subject_id.to_string()).await?,
                false,
            ),
            Err(e) => return Err(e),
        };

        if let Err(error) =
            self.run_tracker_sink(ctx, tracker_actor.clone()).await
        {
            if is_new && let Err(stop_error) = tracker_actor.ask_stop().await {
                return Err(ActorError::Functional {
                    description: format!(
                        "{error}; partial tracker cleanup failed: {stop_error}"
                    ),
                });
            }
            return Err(error);
        }

        if let Err(error) = tracker_actor
            .ask(TrackerMessage::UpdateLedger {
                events: vec![ledger],
            })
            .await
        {
            if is_new && let Err(stop_error) = tracker_actor.ask_stop().await {
                return Err(ActorError::Functional {
                    description: format!(
                        "{error}; partial tracker cleanup failed: {stop_error}"
                    ),
                });
            }
            return Err(error);
        }

        if let Err(error) = self
            .register_subject_in_node(
                ctx,
                metadata.owner.clone(),
                metadata.subject_id.clone(),
                SubjectData::Tracker {
                    governance_id: metadata.governance_id.clone(),
                    schema_id: metadata.schema_id.clone(),
                    namespace: metadata.namespace.to_string(),
                    active: true,
                },
            )
            .await
        {
            if is_new && let Err(stop_error) = tracker_actor.ask_stop().await {
                return Err(ActorError::Functional {
                    description: format!(
                        "{error}; partial tracker cleanup failed: {stop_error}"
                    ),
                });
            }
            return Err(error);
        }

        Ok(())
    }

    async fn create_governance(
        &self,
        ctx: &mut ActorContext<Self>,
        subject_id: &DigestIdentifier,
        metadata: crate::subject::Metadata,
        ledger: Ledger,
    ) -> Result<(), ActorError> {
        let governance_data = serde_json::from_value::<GovernanceData>(
            metadata.properties.0.clone(),
        )
        .map_err(|e| ActorError::Functional {
            description: format!(
                "Governance properties must be GovernanceData: {e}"
            ),
        })?;

        // Fast path only for a completely initialized and registered
        // governance: a leftover child from a failed attempt resumes
        // the idempotent steps below instead of confirming a partial
        // creation.
        if ctx
            .get_child::<Governance>(&subject_id.to_string())
            .await
            .is_ok()
            && crate::model::common::node::get_subject_data(ctx, subject_id)
                .await?
                .is_some()
        {
            return Ok(());
        }

        // Fresh governance: no history to heal, the create flow
        // writes everything live. Skip without marking (future boots
        // with history decide via `needs_sync`).
        let skip_reconcile = true;
        let (governance_actor, is_new) = match ctx
            .create_child(
                &subject_id.to_string(),
                Governance::initial((
                    Some((SubjectMetadata::new(&metadata), governance_data)),
                    self.our_key.clone(),
                    self.hash,
                    self.is_service,
                    skip_reconcile,
                )),
            )
            .await
        {
            Ok(actor) => (actor, true),
            Err(ActorError::Exists { .. }) => (
                ctx.get_child::<Governance>(&subject_id.to_string()).await?,
                false,
            ),
            Err(e) => return Err(e),
        };

        if let Err(error) = self
            .run_governance_sink(ctx, governance_actor.clone())
            .await
        {
            if is_new && let Err(stop_error) = governance_actor.ask_stop().await
            {
                return Err(ActorError::Functional {
                    description: format!(
                        "{error}; partial governance cleanup failed: {stop_error}"
                    ),
                });
            }
            return Err(error);
        }

        // Idempotent resume: a duplicate genesis is skipped by
        // sequence number, so re-sending it to an already applied
        // child heals nothing and breaks nothing.
        if let Err(error) = governance_actor
            .ask(GovernanceMessage::UpdateLedger {
                events: vec![ledger],
                // The create event of a just-created governance is
                // applied standalone: nothing to defer.
                defer_acquisition: false,
            })
            .await
        {
            if is_new && let Err(stop_error) = governance_actor.ask_stop().await
            {
                return Err(ActorError::Functional {
                    description: format!(
                        "{error}; partial governance cleanup failed: {stop_error}"
                    ),
                });
            }
            return Err(error);
        }

        if let Err(error) = self
            .register_subject_in_node(
                ctx,
                metadata.owner.clone(),
                metadata.subject_id.clone(),
                SubjectData::Governance { active: true },
            )
            .await
        {
            if is_new && let Err(stop_error) = governance_actor.ask_stop().await
            {
                return Err(ActorError::Functional {
                    description: format!(
                        "{error}; partial governance cleanup failed: {stop_error}"
                    ),
                });
            }
            return Err(error);
        }

        Ok(())
    }

    fn metadata_from_create_ledger(
        ledger: &Ledger,
    ) -> Result<crate::subject::Metadata, ActorError> {
        match &ledger.protocols {
            Protocols::Create { validation, .. } => {
                if let ValidationMetadata::Metadata(metadata) =
                    &validation.validation_metadata
                {
                    Ok(*metadata.clone())
                } else {
                    Err(ActorError::Functional {
                        description:
                            "Create validation metadata must be Metadata"
                                .to_owned(),
                    })
                }
            }
            _ => Err(ActorError::Functional {
                description:
                    "SubjectManager create flow requires a create ledger"
                        .to_owned(),
            }),
        }
    }

    async fn run_tracker_sink(
        &self,
        ctx: &ActorContext<Self>,
        actor: ActorRef<Tracker>,
    ) -> Result<(), ActorError> {
        #[cfg(feature = "test")]
        if ctx
            .system()
            .get_helper::<crate::helpers::network::test_faults::SharedFaultRegistry>("test_faults")
            .and_then(|registry| {
                registry
                    .lock()
                    .ok()
                    .map(|mut faults| faults.take_fail_next_sink())
            })
            .unwrap_or(false)
        {
            return Err(ActorError::Functional {
                description: "injected sink setup failure".to_owned(),
            });
        };
        let safe_mode = if let Some(config) =
            ctx.system()
                .get_helper::<crate::system::ConfigHelper>("config")
        {
            config.safe_mode
        } else {
            return Err(ActorError::Helper {
                name: "config".to_owned(),
                reason: "Not found".to_owned(),
            });
        };

        if safe_mode {
            return Ok(());
        }

        let Some(ext_db): Option<Arc<ExternalDB>> =
            ctx.system().get_helper("ext_db")
        else {
            return Err(ActorError::Helper {
                name: "ext_db".to_owned(),
                reason: "Not found".to_owned(),
            });
        };

        let sink = actor.register_sink("internal", None)?;
        sink.add("ext_db", ext_db.get_sink_data())?;
        Ok(())
    }

    async fn run_governance_sink(
        &self,
        ctx: &ActorContext<Self>,
        actor: ActorRef<Governance>,
    ) -> Result<(), ActorError> {
        #[cfg(feature = "test")]
        if ctx
            .system()
            .get_helper::<crate::helpers::network::test_faults::SharedFaultRegistry>("test_faults")
            .and_then(|registry| {
                registry
                    .lock()
                    .ok()
                    .map(|mut faults| faults.take_fail_next_sink())
            })
            .unwrap_or(false)
        {
            return Err(ActorError::Functional {
                description: "injected sink setup failure".to_owned(),
            });
        };
        let safe_mode = if let Some(config) =
            ctx.system()
                .get_helper::<crate::system::ConfigHelper>("config")
        {
            config.safe_mode
        } else {
            return Err(ActorError::Helper {
                name: "config".to_owned(),
                reason: "Not found".to_owned(),
            });
        };

        if safe_mode {
            return Ok(());
        }

        let Some(ext_db): Option<Arc<ExternalDB>> =
            ctx.system().get_helper("ext_db")
        else {
            return Err(ActorError::Helper {
                name: "ext_db".to_owned(),
                reason: "Not found".to_owned(),
            });
        };

        let sink = actor.register_sink("internal", None)?;
        sink.add("ext_db", ext_db.get_sink_data())?;
        Ok(())
    }

    async fn register_subject_in_node(
        &self,
        ctx: &ActorContext<Self>,
        owner: PublicKey,
        subject_id: DigestIdentifier,
        data: SubjectData,
    ) -> Result<(), ActorError> {
        #[cfg(feature = "test")]
        if ctx
            .system()
            .get_helper::<crate::helpers::network::test_faults::SharedFaultRegistry>("test_faults")
            .and_then(|registry| {
                registry
                    .lock()
                    .ok()
                    .map(|mut faults| faults.take_fail_next_node_register())
            })
            .unwrap_or(false)
        {
            return Err(ActorError::Functional {
                description: "injected node registration failure".to_owned(),
            });
        };
        let node = ctx.get_parent::<Node>().await?;
        let response = node
            .ask(NodeMessage::RegisterSubject {
                owner,
                subject_id,
                data,
            })
            .await?;

        match response {
            NodeResponse::Ok => Ok(()),
            _ => Err(ActorError::UnexpectedResponse {
                path: ctx.path().parent(),
                expected: "NodeResponse::Ok".to_owned(),
            }),
        }
    }
}

#[async_trait]
impl Actor for SubjectManager {
    type Event = ();
    type Message = SubjectManagerMessage;
    type Response = SubjectManagerResponse;
    type SinkEvent = ();
    type ChildError = ActorError;
    type ChildFault = ActorError;

    fn get_span(_id: &str, parent_span: Option<Span>) -> tracing::Span {
        parent_span.map_or_else(
            || info_span!("SubjectManager"),
            |parent_span| info_span!(parent: parent_span, "SubjectManager"),
        )
    }
}

impl NotPersistentActor for SubjectManager {}

#[async_trait]
impl Handler<Self> for SubjectManager {
    async fn handle_message(
        &mut self,
        _: ActorPath,
        msg: SubjectManagerMessage,
        ctx: &mut ActorContext<Self>,
    ) -> Result<SubjectManagerResponse, ActorError> {
        match msg {
            SubjectManagerMessage::UpGovernances {
                governance_ids,
                dirty_boot,
            } => {
                debug!(
                    governance_count = governance_ids.len(),
                    "Governance bootstrap requested"
                );
                self.dirty_boot = Some(dirty_boot);
                self.up_governances(ctx, governance_ids).await?;
                Ok(SubjectManagerResponse::Up)
            }
            SubjectManagerMessage::Up {
                subject_id,
                requester,
                create_ledger,
            } => {
                debug!(
                    subject_id = %subject_id,
                    requester = %requester,
                    "Subject up requested"
                );
                self.up(ctx, subject_id, requester, create_ledger).await?;
                Ok(SubjectManagerResponse::Up)
            }
            SubjectManagerMessage::Finish {
                subject_id,
                requester,
            } => {
                debug!(
                    subject_id = %subject_id,
                    requester = %requester,
                    "Subject finish requested"
                );
                self.finish(ctx, subject_id, requester).await?;
                Ok(SubjectManagerResponse::Finish)
            }
            SubjectManagerMessage::DeleteTracker { subject_id } => {
                debug!(
                    subject_id = %subject_id,
                    "Tracker delete requested"
                );
                self.delete_tracker(ctx, subject_id).await?;
                Ok(SubjectManagerResponse::DeleteTracker)
            }
            SubjectManagerMessage::DeleteGovernance { subject_id } => {
                debug!(
                    subject_id = %subject_id,
                    "Governance delete requested"
                );
                self.delete_governance(ctx, subject_id).await?;
                Ok(SubjectManagerResponse::DeleteGovernance)
            }
            SubjectManagerMessage::HasLiveRequesters { subject_id } => {
                let live = self
                    .subjects
                    .get(&subject_id)
                    .is_some_and(|entry| !entry.requesters.is_empty());
                Ok(SubjectManagerResponse::HasLiveRequesters(live))
            }
            SubjectManagerMessage::NoteSuccess {
                subject_id,
                attempt,
            } => {
                self.last_success.insert(subject_id, attempt);
                Ok(SubjectManagerResponse::NoteSuccess)
            }
            SubjectManagerMessage::ShouldPurge {
                subject_id,
                attempt,
            } => {
                let owned = self
                    .last_success
                    .get(&subject_id)
                    .is_none_or(|last| *last == attempt);
                Ok(SubjectManagerResponse::ShouldPurge(owned))
            }
            SubjectManagerMessage::BeginAttempt {
                subject_id,
                attempt,
            } => {
                self.active_attempts
                    .entry(subject_id)
                    .or_default()
                    .insert(attempt);
                Ok(SubjectManagerResponse::Ok)
            }
            SubjectManagerMessage::EndAttempt {
                subject_id,
                attempt,
            } => {
                if let Some(active) = self.active_attempts.get_mut(&subject_id)
                {
                    active.remove(&attempt);
                    if active.is_empty() {
                        self.active_attempts.remove(&subject_id);
                        self.last_success.remove(&subject_id);
                    }
                }
                Ok(SubjectManagerResponse::Ok)
            }
            SubjectManagerMessage::GetLastSuccessLen => Ok(
                SubjectManagerResponse::LastSuccessLen(self.last_success.len()),
            ),
            SubjectManagerMessage::GetActiveAttemptsLen => {
                Ok(SubjectManagerResponse::ActiveAttemptsLen(
                    self.active_attempts.values().map(HashSet::len).sum(),
                ))
            }
            SubjectManagerMessage::GetLastSuccess { subject_id } => {
                Ok(SubjectManagerResponse::LastSuccess(
                    self.last_success.get(&subject_id).copied(),
                ))
            }
            SubjectManagerMessage::ListRequesters { subject_id } => {
                let mut requesters: Vec<String> = self
                    .subjects
                    .get(&subject_id)
                    .map(|entry| entry.requesters.iter().cloned().collect())
                    .unwrap_or_default();
                requesters.sort();
                Ok(SubjectManagerResponse::Requesters(requesters))
            }
            #[cfg(feature = "test")]
            SubjectManagerMessage::TestEvictEntry { subject_id } => {
                self.subjects.remove(&subject_id);
                self.last_success.remove(&subject_id);
                self.active_attempts.remove(&subject_id);
                Ok(SubjectManagerResponse::Ok)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ave_common::identity::HashAlgorithm;

    fn manager() -> SubjectManager {
        SubjectManager::new(
            Arc::new(PublicKey::default()),
            HashAlgorithm::Blake3,
            false,
            false,
        )
    }

    fn subject(n: u8) -> DigestIdentifier {
        DigestIdentifier::new(HashAlgorithm::Blake3, vec![n; 32]).unwrap()
    }

    #[test]
    fn needs_sync_once_per_boot() {
        let mut manager = manager();
        // Unknown dirtiness reads as dirty: safe direction.
        assert!(manager.needs_sync(&subject(1)));
        // Second boot of the same subject skips.
        assert!(!manager.needs_sync(&subject(1)));
        // Other subjects still sync.
        assert!(manager.needs_sync(&subject(2)));
    }

    #[test]
    fn needs_sync_never_on_clean_boot() {
        let mut manager = manager();
        manager.dirty_boot = Some(false);
        assert!(!manager.needs_sync(&subject(1)));
        assert!(!manager.needs_sync(&subject(1)));
    }
}
