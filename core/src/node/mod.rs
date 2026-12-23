//! Node module
//!

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, atomic::AtomicU64},
};

use borsh::{BorshDeserialize, BorshSerialize};
use register::Register;
use tokio::fs;
use tracing::{Span, debug, error, info_span};

use crate::{
    auth::{SubjectAccess, SubjectAccessInitParams},
    config::SinkTarget,
    db::{Storable, check_dir_writable},
    distribution::worker::DistriWorker,
    governance::{
        Governance, GovernanceMessage, GovernanceResponse,
        witnesses_register::{
            WitnessesRegister, WitnessesRegisterMessage,
            WitnessesRegisterResponse,
        },
    },
    helpers::{db::ExternalDB, network::service::NetworkSender},
    manual_distribution::ManualDistribution,
    model::{common::node::SignTypesNode, event::Ledger},
    node::subject_manager::{SubjectManager, SubjectManagerMessage},
    sink::{
        SinkManager, SinkManagerInitParams, SinkManagerMessage, SinkRegistry,
        SinkRegistryMessage, SinkRegistryResponse,
    },
    subject::replay_sink_events as replay_ledgers_to_sink_events,
    system::ConfigHelper,
    tracker::{Tracker, TrackerMessage, TrackerResponse},
};

use ave_common::{
    SchemaType,
    identity::{
        DigestIdentifier, HashAlgorithm, PublicKey, Signature, keys::KeyPair,
    },
    response::SinkEventsPage,
};

use async_trait::async_trait;
use ave_actors::PersistentActor;
use ave_actors::{
    Actor, ActorContext, ActorError, ActorPath, ActorRef, Event, Handler,
    Message, Response, SystemRef,
};
use serde::{Deserialize, Serialize};

pub mod register;
pub mod subject_manager;

#[derive(
    Clone, Debug, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub struct TransferSubject {
    pub name: Option<String>,
    pub subject_id: DigestIdentifier,
    pub new_owner: PublicKey,
    pub actual_owner: PublicKey,
}

#[derive(
    Clone, Debug, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub struct TransferData {
    pub name: Option<String>,
    pub new_owner: PublicKey,
    pub actual_owner: PublicKey,
}

#[derive(
    Clone,
    Debug,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
    Eq,
    PartialEq,
)]
pub enum SubjectData {
    Tracker {
        governance_id: DigestIdentifier,
        schema_id: SchemaType,
        namespace: String,
        active: bool,
    },
    Governance {
        active: bool,
    },
}

impl SubjectData {
    pub fn get_schema_id(&self) -> SchemaType {
        match self {
            Self::Tracker { schema_id, .. } => schema_id.clone(),
            Self::Governance { .. } => SchemaType::Governance,
        }
    }

    pub fn get_governance_id(&self) -> Option<DigestIdentifier> {
        match self {
            Self::Tracker { governance_id, .. } => Some(governance_id.clone()),
            Self::Governance { .. } => None,
        }
    }

    pub fn get_namespace(&self) -> String {
        match self {
            Self::Tracker { namespace, .. } => namespace.clone(),
            Self::Governance { .. } => String::default(),
        }
    }

    pub const fn get_active(&self) -> bool {
        match self {
            Self::Tracker { active, .. } => *active,
            Self::Governance { active } => *active,
        }
    }

    pub const fn eol(&mut self) {
        match self {
            Self::Tracker { active, .. } => *active = false,
            Self::Governance { active } => *active = false,
        };
    }
}

/// Node struct.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Node {
    /// Owner of the node.
    #[serde(skip)]
    owner: KeyPair,
    #[serde(skip)]
    our_key: Arc<PublicKey>,
    #[serde(skip)]
    hash: Option<HashAlgorithm>,
    #[serde(skip)]
    is_service: bool,
    #[serde(skip)]
    only_clear_events: bool,
    #[serde(skip)]
    ledger_batch_size: u64,
    /// The node's owned subjects.
    owned_subjects: HashMap<DigestIdentifier, SubjectData>,
    /// The node's known subjects.
    known_subjects: HashMap<DigestIdentifier, SubjectData>,

    transfer_subjects: HashMap<DigestIdentifier, TransferData>,

    reject_subjects: HashSet<DigestIdentifier>,

    /// Whether the last shutdown was dirty (crash, power loss) or
    /// unknown. Subjects skip boot reconciliation only when this is
    /// false, which solely the explicit clean-shutdown handshake
    /// (`PrepareCleanShutdown`) persists. Safe default: sync.
    dirty_shutdown: bool,

    /// Boot governances still to report reconciliation. Runtime
    /// only: restarts re-derive it from persisted subjects.
    #[serde(skip)]
    pending_reconcile: HashSet<DigestIdentifier>,
    /// Monotonic copy-attempt clock shared by every distributor on
    /// this node. Attempt ids must be unique across workers (batch
    /// and single paths), otherwise concurrent copies on different
    /// workers could share an id and defeat attempt-owned rollback.
    /// Runtime only: never persisted, every boot restarts at one
    /// (zero stays reserved as unset).
    #[serde(skip)]
    attempt_clock: Arc<AtomicU64>,
}

// Manual Borsh implementation to skip the 'owner' field
impl BorshSerialize for Node {
    fn serialize<W: std::io::Write>(
        &self,
        writer: &mut W,
    ) -> std::io::Result<()> {
        // Serialize only the fields we want to persist, skipping 'owner'
        BorshSerialize::serialize(&self.owned_subjects, writer)?;
        BorshSerialize::serialize(&self.known_subjects, writer)?;
        BorshSerialize::serialize(&self.transfer_subjects, writer)?;
        BorshSerialize::serialize(&self.reject_subjects, writer)?;
        BorshSerialize::serialize(&self.dirty_shutdown, writer)?;
        Ok(())
    }
}

impl BorshDeserialize for Node {
    fn deserialize_reader<R: std::io::Read>(
        reader: &mut R,
    ) -> std::io::Result<Self> {
        // Deserialize the persisted fields
        let owned_subjects =
            HashMap::<DigestIdentifier, SubjectData>::deserialize_reader(
                reader,
            )?;
        let known_subjects =
            HashMap::<DigestIdentifier, SubjectData>::deserialize_reader(
                reader,
            )?;
        let transfer_subjects =
            HashMap::<DigestIdentifier, TransferData>::deserialize_reader(
                reader,
            )?;
        let reject_subjects =
            HashSet::<DigestIdentifier>::deserialize_reader(reader)?;
        // The flag did not exist before boot reconciliation: old
        // snapshots decode to dirty (safe direction: sync).
        let dirty_shutdown = bool::deserialize_reader(reader).unwrap_or(true);

        // Create a default/placeholder KeyPair for 'owner'
        // This will be replaced by the actual owner during actor initialization
        let owner = KeyPair::default();
        // Runtime-only: the store re-injects the live key through
        // `restore_runtime` before any replay touches this base.
        let our_key = Arc::new(PublicKey::default());
        let hash = None;

        Ok(Self {
            hash,
            our_key,
            owner,
            ledger_batch_size: SINK_REPLAY_LEDGER_BATCH_SIZE,
            owned_subjects,
            known_subjects,
            transfer_subjects,
            reject_subjects,
            dirty_shutdown,
            is_service: false,
            only_clear_events: false,
            pending_reconcile: HashSet::new(),
            attempt_clock: Arc::new(AtomicU64::new(1)),
        })
    }
}

/// Ledger page size for sink-event replay scans. Paging only:
/// any positive value returns the same events.
pub(crate) const SINK_REPLAY_LEDGER_BATCH_SIZE: u64 = 100;

/// Inputs for mailbox-free ledger replay for sink events (see
/// [`Node::replay_sink_events`]): the resolved subject plus the
/// range and paging the caller asked for.
pub(crate) struct SinkReplayInput<'a> {
    pub system: &'a SystemRef,
    pub subject_manager: &'a ActorRef<SubjectManager>,
    pub our_key: &'a str,
    pub subject_data: SubjectData,
    pub subject_id: &'a DigestIdentifier,
    pub from_sn: u64,
    pub to_sn: Option<u64>,
    pub limit: u64,
    pub ledger_batch_size: u64,
}

impl Node {
    fn hash(&self) -> Result<HashAlgorithm, ActorError> {
        self.hash.ok_or_else(|| ActorError::FunctionalCritical {
            description: "Hash is None".to_string(),
        })
    }

    fn get_subject_data(
        &self,
        subject_id: &DigestIdentifier,
    ) -> Option<SubjectData> {
        self.owned_subjects
            .get(subject_id)
            .or_else(|| self.known_subjects.get(subject_id))
            .cloned()
    }

    /// Adds a subject to the node's owned subjects.
    pub fn transfer_subject(&mut self, data: TransferSubject) {
        if data.new_owner == *self.our_key {
            self.reject_subjects.remove(&data.subject_id);
        }

        self.transfer_subjects.insert(
            data.subject_id,
            TransferData {
                name: data.name,
                new_owner: data.new_owner,
                actual_owner: data.actual_owner,
            },
        );
    }

    pub fn delete_transfer(&mut self, subject_id: &DigestIdentifier) {
        if let Some(data) = self.transfer_subjects.remove(subject_id)
            && data.new_owner == *self.our_key
        {
            self.reject_subjects.insert(subject_id.clone());
        }
    }

    pub fn confirm_transfer(&mut self, subject_id: DigestIdentifier) {
        if let Some(data) = self.transfer_subjects.remove(&subject_id) {
            if data.actual_owner == *self.our_key {
                if let Some(data) = self.owned_subjects.remove(&subject_id) {
                    self.known_subjects.insert(subject_id, data);
                }
            } else if data.new_owner == *self.our_key
                && let Some(data) = self.known_subjects.remove(&subject_id)
            {
                self.owned_subjects.insert(subject_id, data);
            };
        };
    }

    pub fn eol(&mut self, subject_id: DigestIdentifier, i_owner: bool) {
        if i_owner {
            if let Some(data) = self.owned_subjects.get_mut(&subject_id) {
                data.eol();
            }
        } else if let Some(data) = self.known_subjects.get_mut(&subject_id) {
            data.eol();
        }
    }

    pub fn register_subject(
        &mut self,
        subject_id: DigestIdentifier,
        owner: PublicKey,
        data: SubjectData,
    ) {
        if *self.our_key == owner {
            self.owned_subjects.insert(subject_id, data);
        } else {
            self.known_subjects.insert(subject_id, data);
        }
    }

    pub fn delete_subject(&mut self, subject_id: &DigestIdentifier) {
        self.owned_subjects
            .remove(subject_id)
            .or_else(|| self.known_subjects.remove(subject_id));

        self.transfer_subjects.remove(subject_id);
        self.reject_subjects.remove(subject_id);
    }

    fn governance_trackers(
        &self,
        governance_id: &DigestIdentifier,
    ) -> Vec<DigestIdentifier> {
        self.owned_subjects
            .iter()
            .chain(self.known_subjects.iter())
            .filter_map(|(subject_id, data)| match data {
                SubjectData::Tracker {
                    governance_id: tracker_governance_id,
                    ..
                } if tracker_governance_id == governance_id => {
                    Some(subject_id.clone())
                }
                _ => None,
            })
            .collect()
    }

    fn sign<T: BorshSerialize>(
        &self,
        content: &T,
    ) -> Result<Signature, ActorError> {
        Signature::new(content, &self.owner).map_err(|e| {
            ActorError::Functional {
                description: format!("{}", e),
            }
        })
    }

    async fn build_compilation_dir(
        ctx: &ActorContext<Self>,
    ) -> Result<(), ActorError> {
        let contracts_path = if let Some(config) =
            ctx.system().get_helper::<ConfigHelper>("config")
        {
            config.contracts_path
        } else {
            error!(msg_type = "Config", "Config helper not found");
            return Err(ActorError::Helper {
                name: "config".to_owned(),
                reason: "Not found".to_string(),
            });
        };

        let dir = contracts_path.join("contracts");

        // Passive permission check before creating anything
        if let Err(e) = check_dir_writable(&dir) {
            return Err(ActorError::FunctionalCritical {
                description: format!(
                    "Contracts directory permission check failed: {e}"
                ),
            });
        }

        if !Path::new(&dir).exists() {
            fs::create_dir_all(&dir).await.map_err(|e| {
                error!(
                    error = %e,
                    path = ?dir,
                    "Failed to create contracts directory"
                );
                ActorError::FunctionalCritical {
                    description: format!("Can not create contracts dir: {}", e),
                }
            })?;
        }
        Ok(())
    }

    /// Stops the gossip distributor of a subject leaving this node
    /// (delete, transfer out, end of life): without it the actor keeps
    /// gossiping and serving with stale roles, leaking the actor. A
    /// missing distributor is not an error.
    async fn remove_distributor(
        &self,
        ctx: &ActorContext<Self>,
        subject_id: &DigestIdentifier,
    ) {
        let distributor_name = format!("distributor_{}", subject_id);
        if let Ok(distributor) =
            ctx.get_child::<DistriWorker>(&distributor_name).await
            && let Err(e) = distributor.ask_stop().await
        {
            debug!(
                subject_id = %subject_id,
                error = %e,
                "Failed to stop subject distributor"
            );
        }
    }

    async fn create_distributors(
        &self,
        ctx: &mut ActorContext<Self>,
        network: &Arc<NetworkSender>,
    ) -> Result<(), ActorError> {
        let hash = self.hash()?;

        for subject in self.owned_subjects.keys() {
            let distributor_name = format!("distributor_{}", subject);
            if ctx
                .get_child::<DistriWorker>(&distributor_name)
                .await
                .is_err()
            {
                ctx.create_child(
                    &distributor_name,
                    DistriWorker {
                        our_key: self.our_key.clone(),
                        network: network.clone(),
                        ledger_batch_size: self.ledger_batch_size,
                        transfer_verifier: crate::distribution::transfer_verifier::TransferVerifier::new(hash, self.our_key.clone()),
                        hash,
                        deferred: crate::distribution::deferred::DeferredStore::new(),
                        verify_cursors: crate::distribution::transfer_verifier::VerifyCursorStore::new(),
                        pending_auth: std::collections::HashMap::new(),
                        dead_supervised_rounds:
                            std::collections::HashMap::new(),
                        dead_supervised_round_order:
                            std::collections::VecDeque::new(),
                            attempt_clock: self.attempt_clock.clone(),
                            frag_assemblies:
                                std::collections::HashMap::new(),
                            frag_ready_mains:
                                std::collections::HashMap::new(),
                            frag_ready_auxes:
                                std::collections::HashMap::new(),
                            frag_generation: 0,
                        #[cfg(feature = "test")]
                        test_modes_fault:
                            std::sync::atomic::AtomicU8::new(0),
                        #[cfg(feature = "test")]
                        test_fail_next_note_dead:
                            std::sync::atomic::AtomicU64::new(0),
                        #[cfg(feature = "test")]
                        frag_decode_attempts:
                            std::sync::atomic::AtomicU64::new(0),
                        #[cfg(feature = "test")]
                        frag_expired:
                            std::sync::atomic::AtomicU64::new(0),
                    },
                )
                .await?;
            }
        }

        for subject in self.known_subjects.keys() {
            let distributor_name = format!("distributor_{}", subject);
            if ctx
                .get_child::<DistriWorker>(&distributor_name)
                .await
                .is_err()
            {
                ctx.create_child(
                    &distributor_name,
                    DistriWorker {
                        our_key: self.our_key.clone(),
                        network: network.clone(),
                        ledger_batch_size: self.ledger_batch_size,
                        transfer_verifier: crate::distribution::transfer_verifier::TransferVerifier::new(hash, self.our_key.clone()),
                        hash,
                        deferred: crate::distribution::deferred::DeferredStore::new(),
                        verify_cursors: crate::distribution::transfer_verifier::VerifyCursorStore::new(),
                        pending_auth: std::collections::HashMap::new(),
                        dead_supervised_rounds:
                            std::collections::HashMap::new(),
                        dead_supervised_round_order:
                            std::collections::VecDeque::new(),
                            attempt_clock: self.attempt_clock.clone(),
                            frag_assemblies:
                                std::collections::HashMap::new(),
                            frag_ready_mains:
                                std::collections::HashMap::new(),
                            frag_ready_auxes:
                                std::collections::HashMap::new(),
                            frag_generation: 0,
                        #[cfg(feature = "test")]
                        test_modes_fault:
                            std::sync::atomic::AtomicU8::new(0),
                        #[cfg(feature = "test")]
                        test_fail_next_note_dead:
                            std::sync::atomic::AtomicU64::new(0),
                        #[cfg(feature = "test")]
                        frag_decode_attempts:
                            std::sync::atomic::AtomicU64::new(0),
                        #[cfg(feature = "test")]
                        frag_expired:
                            std::sync::atomic::AtomicU64::new(0),
                    },
                )
                .await?;
            }
        }

        Ok(())
    }

    fn governance_ids(&self) -> Vec<DigestIdentifier> {
        let mut governance_ids = self
            .owned_subjects
            .iter()
            .filter(|(_, data)| matches!(data, SubjectData::Governance { .. }))
            .map(|(subject_id, _)| subject_id.clone())
            .collect::<HashSet<_>>();

        governance_ids.extend(
            self.known_subjects
                .iter()
                .filter(|(_, data)| {
                    matches!(data, SubjectData::Governance { .. })
                })
                .map(|(subject_id, _)| subject_id.clone()),
        );

        governance_ids.into_iter().collect()
    }

    pub(crate) async fn get_tracker_ledger_batch(
        actor: &ActorRef<Tracker>,
        lo_sn: Option<u64>,
        hi_sn: u64,
    ) -> Result<(Vec<Ledger>, bool), ActorError> {
        let response = actor
            .ask(TrackerMessage::GetLedger { lo_sn, hi_sn })
            .await?;

        match response {
            TrackerResponse::Ledger { ledger, is_all } => Ok((ledger, is_all)),
            _ => Err(ActorError::UnexpectedResponse {
                path: actor.path(),
                expected: "TrackerResponse::Ledger".to_owned(),
            }),
        }
    }

    pub(crate) async fn get_governance_ledger_batch(
        actor: &ActorRef<Governance>,
        lo_sn: Option<u64>,
        hi_sn: u64,
    ) -> Result<(Vec<Ledger>, bool), ActorError> {
        let response = actor
            .ask(GovernanceMessage::GetLedger { lo_sn, hi_sn })
            .await?;

        match response {
            GovernanceResponse::Ledger { ledger, is_all } => {
                Ok((ledger, is_all))
            }
            _ => Err(ActorError::UnexpectedResponse {
                path: actor.path(),
                expected: "GovernanceResponse::Ledger".to_owned(),
            }),
        }
    }

    pub(crate) async fn collect_tracker_ledger(
        system: &SystemRef,
        subject_id: &DigestIdentifier,
        hi_sn: u64,
        ledger_batch_size: u64,
    ) -> Result<Vec<Ledger>, ActorError> {
        let path = ActorPath::from(format!(
            "/user/node/subject_manager/{}",
            subject_id
        ));
        let tracker = system.get_actor::<Tracker>(&path).await?;
        let mut ledger = Vec::new();
        let mut lo_sn = None;

        loop {
            let from_sn = lo_sn.map_or(0_u64, |sn: u64| sn.saturating_add(1));
            let batch_hi_sn = from_sn
                .saturating_add(ledger_batch_size)
                .saturating_sub(1)
                .min(hi_sn);
            let (mut batch, _) =
                Self::get_tracker_ledger_batch(&tracker, lo_sn, batch_hi_sn)
                    .await?;
            if batch.is_empty() {
                break;
            }
            lo_sn = batch.last().map(|event| event.sn);
            ledger.append(&mut batch);
            // Stop on the global objective, not on the page flag: a
            // page read reports completion of its own range, which
            // says nothing about the remaining history.
            if lo_sn.is_some_and(|sn| sn >= hi_sn) {
                break;
            }
        }

        Ok(ledger)
    }

    pub(crate) async fn collect_governance_ledger(
        system: &SystemRef,
        subject_id: &DigestIdentifier,
        hi_sn: u64,
        ledger_batch_size: u64,
    ) -> Result<Vec<Ledger>, ActorError> {
        let path = ActorPath::from(format!(
            "/user/node/subject_manager/{}",
            subject_id
        ));
        let governance = system.get_actor::<Governance>(&path).await?;
        let mut ledger = Vec::new();
        let mut lo_sn = None;

        loop {
            let from_sn = lo_sn.map_or(0_u64, |sn: u64| sn.saturating_add(1));
            let batch_hi_sn = from_sn
                .saturating_add(ledger_batch_size)
                .saturating_sub(1)
                .min(hi_sn);
            let (mut batch, _) = Self::get_governance_ledger_batch(
                &governance,
                lo_sn,
                batch_hi_sn,
            )
            .await?;
            if batch.is_empty() {
                break;
            }
            lo_sn = batch.last().map(|event| event.sn);
            ledger.append(&mut batch);
            // Same as above: the page flag only covers its range.
            if lo_sn.is_some_and(|sn| sn >= hi_sn) {
                break;
            }
        }

        Ok(ledger)
    }

    /// Mailbox-free ledger replay for sink events. This must never
    /// `await` on the [`Node`] actor: it runs while other actors (or
    /// no actor, from the API) hold *their* mailboxes, and the
    /// governance actors it reads may themselves be waiting on
    /// [`Node`] mid-transfer. Waiting on [`Node`] here would
    /// deadlock the central actor exactly as the old in-handler
    /// replay did. The caller resolves [`SubjectData`] locally first
    /// (a plain map read on [`Node`]).
    pub(crate) async fn replay_sink_events(
        input: SinkReplayInput<'_>,
    ) -> Result<SinkEventsPage, ActorError> {
        let SinkReplayInput {
            system,
            subject_manager,
            our_key,
            subject_data,
            subject_id,
            from_sn,
            to_sn,
            limit,
            ledger_batch_size,
        } = input;
        if limit == 0 {
            return Err(ActorError::Functional {
                description: "Replay limit must be greater than zero"
                    .to_owned(),
            });
        }
        // Same cap as the HTTP edge: the replay joins every event with
        // per-item buffers, so callers bypassing the edge must not
        // request unbounded batches.
        if limit > crate::api_input_validation::MAX_QUERY_LIMIT {
            return Err(ActorError::Functional {
                description: format!(
                    "Replay limit must not exceed {}",
                    crate::api_input_validation::MAX_QUERY_LIMIT
                ),
            });
        }
        if let Some(to_sn) = to_sn
            && from_sn > to_sn
        {
            return Err(ActorError::Functional {
                description: "Replay range requires from_sn <= to_sn"
                    .to_owned(),
            });
        }

        let sink_timestamp = ave_common::identity::TimeStamp::now().as_nanos();
        let public_key = our_key.to_owned();

        match subject_data {
            SubjectData::Governance { .. } => {
                let path = ActorPath::from(format!(
                    "/user/node/subject_manager/{}",
                    subject_id
                ));
                let governance = system.get_actor::<Governance>(&path).await?;
                let response =
                    governance.ask(GovernanceMessage::GetMetadata).await?;
                let GovernanceResponse::Metadata(metadata) = response else {
                    return Err(ActorError::UnexpectedResponse {
                        path,
                        expected: "GovernanceResponse::Metadata".to_owned(),
                    });
                };
                let hi_sn = to_sn
                    .map(|to_sn| to_sn.min(metadata.sn))
                    .unwrap_or(metadata.sn);
                let ledger = Self::collect_governance_ledger(
                    system,
                    subject_id,
                    hi_sn,
                    ledger_batch_size,
                )
                .await?;
                replay_ledgers_to_sink_events(
                    &ledger,
                    &public_key,
                    from_sn,
                    to_sn,
                    limit,
                    sink_timestamp,
                )
            }
            SubjectData::Tracker { governance_id, .. } => {
                let requester = format!(
                    "node_replay_sink_events:{}:{}:{}",
                    subject_id, from_sn, limit
                );
                subject_manager
                    .ask(SubjectManagerMessage::Up {
                        subject_id: subject_id.clone(),
                        requester: requester.clone(),
                        create_ledger: None,
                    })
                    .await?;

                let result = async {
                    let actor_path = ActorPath::from(format!(
                        "/user/node/subject_manager/{}/witnesses_register",
                        governance_id
                    ));

                    let sn = if let Ok(actor) =
                        system.get_actor::<WitnessesRegister>(&actor_path).await
                    {
                        let response = actor
                            .ask(WitnessesRegisterMessage::GetTrackerSnOwner {
                                subject_id: subject_id.clone(),
                            })
                            .await?;
                        let WitnessesRegisterResponse::TrackerOwnerSn { data } =
                            response
                        else {
                            return Err(ActorError::UnexpectedResponse {
                                path: actor_path,
                                expected:
                                    "WitnessesRegisterResponse::TrackerOwnerSn"
                                        .to_owned(),
                            });
                        };
                        data.map(|(_, sn)| sn).ok_or_else(|| {
                            ActorError::Functional {
                                description: format!(
                                    "local tracker sn not found for subject {}",
                                    subject_id
                                ),
                            }
                        })?
                    } else {
                        // Safe mode fallback: witnesses_register doesn't exist,
                        // get SN directly from tracker
                        let tracker_path = ActorPath::from(format!(
                            "/user/node/subject_manager/{}",
                            subject_id
                        ));
                        let tracker =
                            system.get_actor::<Tracker>(&tracker_path).await?;
                        let response =
                            tracker.ask(TrackerMessage::GetMetadata).await?;
                        let TrackerResponse::Metadata(metadata) = response
                        else {
                            return Err(ActorError::UnexpectedResponse {
                                path: tracker_path,
                                expected: "TrackerResponse::Metadata"
                                    .to_owned(),
                            });
                        };
                        metadata.sn
                    };

                    let hi_sn = to_sn.map(|to_sn| to_sn.min(sn)).unwrap_or(sn);
                    let ledger = Self::collect_tracker_ledger(
                        system,
                        subject_id,
                        hi_sn,
                        ledger_batch_size,
                    )
                    .await?;
                    replay_ledgers_to_sink_events(
                        &ledger,
                        &public_key,
                        from_sn,
                        to_sn,
                        limit,
                        sink_timestamp,
                    )
                }
                .await;

                // The `Up` above holds a requester slot: a lost
                // `Finish` leaks the tracker alive forever, so retry
                // once and fail loud instead of dropping the error.
                if subject_manager
                    .ask(SubjectManagerMessage::Finish {
                        subject_id: subject_id.clone(),
                        requester: requester.clone(),
                    })
                    .await
                    .is_err()
                    && let Err(e) = subject_manager
                        .ask(SubjectManagerMessage::Finish {
                            subject_id: subject_id.clone(),
                            requester,
                        })
                        .await
                {
                    error!(
                        error = %e,
                        "Failed to release replay requester slot after retry"
                    );
                    return Err(e);
                }

                result
            }
        }
    }
}

/// Node message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum NodeMessage {
    GetGovernances,
    SignRequest(Box<SignTypesNode>),
    PendingTransfers,
    RegisterSubject {
        owner: PublicKey,
        subject_id: DigestIdentifier,
        data: SubjectData,
    },
    /// Test-only: ensure the per-subject distributor actor exists
    /// without registering any subject state. Lets a test park a
    /// first copy on its own worker while another worker applies
    /// the concurrent valid copy. Idempotent; production never
    /// sends it.
    #[cfg(feature = "test")]
    EnsureDistributor {
        subject_id: DigestIdentifier,
    },
    GetSubjectData(DigestIdentifier),
    GovernanceTrackers(DigestIdentifier),
    DeleteSubject(DigestIdentifier),
    IOwnerNewOwnerSubject(DigestIdentifier),
    ICanSendLastLedger(DigestIdentifier),
    TransferSubject(TransferSubject),
    RejectTransfer(DigestIdentifier),
    ConfirmTransfer(DigestIdentifier),
    /// A governance finished its boot reconciliation (derived state
    /// caught up to the ledger tip). The node counts them to order
    /// resume and tracker waits; nothing is ever rejected.
    /// Late reports (governances created after boot, or double
    /// reports) are harmless.
    GovernanceReconciled {
        governance_id: DigestIdentifier,
    },
    EOLSubject {
        subject_id: DigestIdentifier,
        i_owner: bool,
    },
    /// Clean-shutdown handshake (binary calls it before stopping
    /// the system on graceful shutdown): persists the clean marker
    /// so the next boot skips reconciliation. Never sent on crash
    /// paths, so a missing marker always means dirty.
    PrepareCleanShutdown,
}

impl Message for NodeMessage {
    fn is_critical(&self) -> bool {
        matches!(
            self,
            Self::TransferSubject(..)
                | Self::DeleteSubject(..)
                | Self::RejectTransfer(..)
                | Self::ConfirmTransfer(..)
                | Self::EOLSubject { .. }
                | Self::PrepareCleanShutdown
        )
    }
}

/// Node response.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum NodeResponse {
    Governances(Vec<DigestIdentifier>),
    SubjectData(Option<SubjectData>),
    GovernanceTrackers(Vec<DigestIdentifier>),
    PendingTransfers(Vec<TransferSubject>),
    SignRequest(Signature),
    IOwnerNewOwner {
        i_owner: bool,
        i_new_owner: Option<bool>,
    },
    Ok,
}

impl Response for NodeResponse {}

/// Node event.
#[derive(
    Clone, Debug, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub enum NodeEvent {
    RegisterSubject {
        owner: PublicKey,
        subject_id: DigestIdentifier,
        data: SubjectData,
    },
    DeleteSubject(DigestIdentifier),
    TransferSubject(TransferSubject),
    RejectTransfer(DigestIdentifier),
    ConfirmTransfer(DigestIdentifier),
    EOLSubject {
        subject_id: DigestIdentifier,
        i_owner: bool,
    },
    /// Clean-shutdown handshake marker: the last shutdown completed
    /// gracefully, so the next boot may skip reconciliation. Appended
    /// last: old journals decode without it.
    MarkCleanShutdown,
    /// New boot marker: opening a boot cycle voids any previous
    /// clean state, so a crash before the next clean handshake can
    /// never be misread as clean. Appended last like the clean
    /// marker, for the same Borsh index stability.
    MarkDirtyBoot,
}

impl Event for NodeEvent {}

#[async_trait]
impl Actor for Node {
    type Event = NodeEvent;
    type Message = NodeMessage;
    type Response = NodeResponse;
    type SinkEvent = ();
    type ChildError = ActorError;
    type ChildFault = ActorError;

    fn get_span(_id: &str, parent_span: Option<Span>) -> tracing::Span {
        parent_span.map_or_else(
            || info_span!("Node"),
            |parent_span| info_span!(parent: parent_span, "Node"),
        )
    }

    fn startup_timeout() -> Option<std::time::Duration> {
        // Booting every governance can recover and re-validate contract
        // artifacts; each artifact operation has its own bounded timeout.
        None
    }

    async fn pre_start(
        &mut self,
        ctx: &mut ave_actors::ActorContext<Self>,
    ) -> Result<(), ActorError> {
        if let Err(e) = Self::build_compilation_dir(ctx).await {
            error!(
                error = %e,
                "Failed to build compilation directory"
            );
            return Err(e);
        }

        // Start store
        if let Err(e) = self.init_store("node", None, true, ctx).await {
            error!(
                error = %e,
                "Failed to initialize node store"
            );
            return Err(e);
        }

        // The restored flag describes how the PREVIOUS cycle ended:
        // capture it for this boot's decision, then immediately open
        // the new cycle as dirty. The marker is durable before any
        // child starts, so a crash anywhere below can never be
        // misread as clean on the next boot.
        let dirty_boot = self.dirty_shutdown;
        if let Err(e) = self.persist(NodeEvent::MarkDirtyBoot, ctx).await {
            error!(
                error = %e,
                "Failed to persist dirty boot marker"
            );
            return Err(e);
        }
        self.dirty_shutdown = true;

        // Create SinkRegistry and populate it from current config.
        let Some(config_helper) =
            ctx.system().get_helper::<ConfigHelper>("config")
        else {
            error!(msg_type = "Config", "Config helper not found");
            return Err(ActorError::Helper {
                name: "config".to_string(),
                reason: "Not found".to_string(),
            });
        };
        let registry_actor = match ctx
            .create_child("sink_registry", SinkRegistry::initial(()))
            .await
        {
            Ok(actor) => actor,
            // A supervised restart re-runs `pre_start` with live
            // children: reuse them instead of failing.
            Err(ActorError::Exists { .. }) => {
                ctx.get_child::<SinkRegistry>("sink_registry").await?
            }
            Err(e) => {
                error!(error = %e, "Failed to create SinkRegistry");
                return Err(e);
            }
        };
        if let Err(e) =
            populate_sink_registry(&registry_actor, &config_helper.sinks).await
        {
            error!(error = %e, "Failed to populate SinkRegistry");
            return Err(e);
        }

        // Create NodeSinkManager for governance events.
        let gov_sinks = config_helper
            .sinks
            .iter()
            .filter(|entry| matches!(
                entry.target,
                SinkTarget::Schema { schema_id: ref id, governance_id: None } if id == "governance"
            ))
            .flat_map(|entry| entry.servers.clone())
            .collect();
        match ctx
            .create_child(
                "node_sink_manager",
                SinkManager::initial(SinkManagerInitParams {
                    sinks: gov_sinks,
                    is_governance: true,
                    node_public_key: self.our_key.to_string(),
                }),
            )
            .await
        {
            Ok(_) => {}
            Err(ActorError::Exists { .. }) => {
                ctx.get_child::<SinkManager>("node_sink_manager").await?;
            }
            Err(e) => {
                error!(error = %e, "Failed to create NodeSinkManager");
                return Err(e);
            }
        }

        let config = config_helper;
        let safe_mode = config.safe_mode;
        let Some(network): Option<Arc<NetworkSender>> =
            ctx.system().get_helper("network")
        else {
            error!("Network helper not found");
            return Err(ActorError::Helper {
                name: "network".to_string(),
                reason: "Not found".to_string(),
            });
        };

        if !safe_mode {
            let register_actor =
                match ctx.create_child("register", Register).await {
                    Ok(actor) => actor,
                    Err(ActorError::Exists { .. }) => {
                        ctx.get_child::<Register>("register").await?
                    }
                    Err(e) => {
                        error!(error = %e, "Failed to create register child");
                        return Err(e);
                    }
                };

            let Some(ext_db): Option<Arc<ExternalDB>> =
                ctx.system().get_helper("ext_db")
            else {
                error!("External DB helper not found");
                return Err(ActorError::Helper {
                    name: "ext_db".to_string(),
                    reason: "Not found".to_string(),
                });
            };

            let sink = register_actor.register_sink("internal", None)?;
            sink.add("ext_db", ext_db.get_register())?;

            match ctx
                .create_child(
                    "manual_distribution",
                    ManualDistribution::new(self.our_key.clone()),
                )
                .await
            {
                Ok(_) => {}
                Err(ActorError::Exists { .. }) => {
                    ctx.get_child::<ManualDistribution>("manual_distribution")
                        .await?;
                }
                Err(e) => {
                    error!(
                        error = %e,
                        "Failed to create manual_distribution child"
                    );
                    return Err(e);
                }
            }

            if let Err(e) = self.create_distributors(ctx, &network).await {
                error!(
                    error = %e,
                    "Failed to create distributors"
                );
                return Err(e);
            }
        }

        let Some(hash) = self.hash else {
            error!("Hash is None during subject manager startup");
            return Err(ActorError::FunctionalCritical {
                description: "Hash is None".to_string(),
            });
        };

        // The access actor first: booting governances query it (sync
        // peers, bans) and must never observe it missing.
        match ctx
            .create_child(
                "auth",
                SubjectAccess::initial(SubjectAccessInitParams {
                    network: network.clone(),
                    our_key: self.our_key.clone(),
                    round_retry_interval_secs: config
                        .sync_update
                        .round_retry_interval_secs,
                    max_round_retries: config.sync_update.max_round_retries,
                    witness_retry_count: config.sync_update.witness_retry_count,
                    witness_retry_interval_secs: config
                        .sync_update
                        .witness_retry_interval_secs,
                }),
            )
            .await
        {
            Ok(_) => {}
            Err(ActorError::Exists { .. }) => {
                ctx.get_child::<SubjectAccess>("auth").await?;
            }
            Err(e) => {
                error!(
                    error = %e,
                    "Failed to create subject_access child"
                );
                return Err(e);
            }
        }

        let subject_manager = match ctx
            .create_child(
                "subject_manager",
                SubjectManager::new(
                    self.our_key.clone(),
                    hash,
                    self.is_service,
                    self.only_clear_events,
                ),
            )
            .await
        {
            Ok(actor) => actor,
            Err(ActorError::Exists { .. }) => {
                ctx.get_child::<SubjectManager>("subject_manager").await?
            }
            Err(e) => {
                error!(error = %e, "Failed to create subject_manager child");
                return Err(e);
            }
        };

        if let Err(e) = subject_manager
            .ask(SubjectManagerMessage::UpGovernances {
                governance_ids: self.governance_ids(),
                dirty_boot,
            })
            .await
        {
            error!(error = %e, "Failed to bootstrap governances");
            return Err(e);
        }

        // Boot reconciliation gate: governances reconcile derived
        // state in their own pre_start and report back; ingress stays
        // gated until every boot governance does. Empty set (fresh
        // node) stays ready: there is nothing to reconcile. The
        // shared helper mirrors the set so gates check per subject
        // without messaging.
        self.pending_reconcile = self.governance_ids().into_iter().collect();
        if let Some(pending) = ctx
            .system()
            .get_helper::<crate::system::PendingReconcile>("pending_reconcile")
        {
            for governance_id in &self.pending_reconcile {
                pending.insert(governance_id.clone());
            }
        }

        let hash = self.hash()?;

        if !safe_mode
            && let Err(e) = ctx
                .create_child(
                    "distributor",
                    DistriWorker {
                        our_key: self.our_key.clone(),
                        network,
                        ledger_batch_size: self.ledger_batch_size,
                        transfer_verifier: crate::distribution::transfer_verifier::TransferVerifier::new(hash, self.our_key.clone()),
                        hash,
                        deferred: crate::distribution::deferred::DeferredStore::new(),
                        verify_cursors: crate::distribution::transfer_verifier::VerifyCursorStore::new(),
                        pending_auth: std::collections::HashMap::new(),
                        dead_supervised_rounds:
                            std::collections::HashMap::new(),
                        dead_supervised_round_order:
                            std::collections::VecDeque::new(),
                            attempt_clock: self.attempt_clock.clone(),
                            frag_assemblies:
                                std::collections::HashMap::new(),
                            frag_ready_mains:
                                std::collections::HashMap::new(),
                            frag_ready_auxes:
                                std::collections::HashMap::new(),
                            frag_generation: 0,
                        #[cfg(feature = "test")]
                        test_modes_fault:
                            std::sync::atomic::AtomicU8::new(0),
                        #[cfg(feature = "test")]
                        test_fail_next_note_dead:
                            std::sync::atomic::AtomicU64::new(0),
                        #[cfg(feature = "test")]
                        frag_decode_attempts:
                            std::sync::atomic::AtomicU64::new(0),
                        #[cfg(feature = "test")]
                        frag_expired:
                            std::sync::atomic::AtomicU64::new(0),
                    },
                )
                .await
        {
            error!(
                error = %e,
                "Failed to create distributor child"
            );
            return Err(e);
        }

        // All node children (including SubjectManager and its governances) are
        // now started. Notify the governance sink manager so it can start
        // workers and trigger catch-up safely.
        let node_sink_manager = ctx
            .get_child::<SinkManager>("node_sink_manager")
            .await
            .map_err(|e| {
                error!(
                    error = %e,
                    "NodeSinkManager not found at end of pre_start"
                );
                e
            })?;
        node_sink_manager
            .tell(SinkManagerMessage::StartupReady)
            .await
            .map_err(|e| {
                error!(
                    error = %e,
                    "Failed to notify NodeSinkManager of startup readiness"
                );
                e
            })?;

        Ok(())
    }
}

#[async_trait]
impl Handler<Self> for Node {
    async fn handle_message(
        &mut self,
        _: ActorPath,
        msg: NodeMessage,
        ctx: &mut ave_actors::ActorContext<Self>,
    ) -> Result<NodeResponse, ActorError> {
        match msg {
            NodeMessage::RegisterSubject {
                owner,
                subject_id,
                data,
            } => {
                // Backstop: new subjects only come from live creation,
                // which is dead in safe mode — but registering here
                // persists a journal event and spawns a distributor,
                // so refuse loudly instead of depending on that.
                if let Some(config) =
                    ctx.system().get_helper::<ConfigHelper>("config")
                    && config.safe_mode
                {
                    return Err(ActorError::Functional {
                        description:
                            "RegisterSubject is not available in safe mode"
                                .to_owned(),
                    });
                }
                let Some(network): Option<Arc<NetworkSender>> =
                    ctx.system().get_helper("network")
                else {
                    error!(
                        msg_type = "RegisterSubject",
                        subject_id = %subject_id,
                        "Network helper not found"
                    );
                    return Err(ActorError::Helper {
                        name: "network".to_string(),
                        reason: "Not found".to_string(),
                    });
                };

                self.on_event(
                    NodeEvent::RegisterSubject {
                        owner,
                        subject_id: subject_id.clone(),
                        data,
                    },
                    ctx,
                )
                .await;

                let hash = self.hash()?;
                let distributor_name = format!("distributor_{}", subject_id);
                if ctx
                    .get_child::<DistriWorker>(&distributor_name)
                    .await
                    .is_err()
                {
                    ctx.create_child(
                        &distributor_name,
                        DistriWorker {
                            our_key: self.our_key.clone(),
                            network,
                            ledger_batch_size: self.ledger_batch_size,
                            transfer_verifier: crate::distribution::transfer_verifier::TransferVerifier::new(hash, self.our_key.clone()),
                            hash,
                            deferred: crate::distribution::deferred::DeferredStore::new(),
                            verify_cursors: crate::distribution::transfer_verifier::VerifyCursorStore::new(),
                        pending_auth: std::collections::HashMap::new(),
                        dead_supervised_rounds:
                            std::collections::HashMap::new(),
                        dead_supervised_round_order:
                            std::collections::VecDeque::new(),
                            attempt_clock: self.attempt_clock.clone(),
                            frag_assemblies:
                                std::collections::HashMap::new(),
                            frag_ready_mains:
                                std::collections::HashMap::new(),
                            frag_ready_auxes:
                                std::collections::HashMap::new(),
                            frag_generation: 0,
                            #[cfg(feature = "test")]
                            test_modes_fault:
                                std::sync::atomic::AtomicU8::new(0),
                            #[cfg(feature = "test")]
                            test_fail_next_note_dead:
                                std::sync::atomic::AtomicU64::new(0),
                            #[cfg(feature = "test")]
                            frag_decode_attempts:
                                std::sync::atomic::AtomicU64::new(0),
                            #[cfg(feature = "test")]
                            frag_expired:
                                std::sync::atomic::AtomicU64::new(0),
                        },
                    )
                    .await?;
                }

                Ok(NodeResponse::Ok)
            }
            #[cfg(feature = "test")]
            NodeMessage::EnsureDistributor { subject_id } => {
                let hash = self.hash()?;
                let distributor_name = format!("distributor_{}", subject_id);
                if ctx
                    .get_child::<DistriWorker>(&distributor_name)
                    .await
                    .is_err()
                {
                    let Some(network): Option<Arc<NetworkSender>> =
                        ctx.system().get_helper("network")
                    else {
                        return Err(ActorError::Helper {
                            name: "network".to_string(),
                            reason: "Not found".to_string(),
                        });
                    };
                    ctx.create_child(
                        &distributor_name,
                        DistriWorker {
                            our_key: self.our_key.clone(),
                            network,
                            ledger_batch_size: self.ledger_batch_size,
                            transfer_verifier: crate::distribution::transfer_verifier::TransferVerifier::new(hash, self.our_key.clone()),
                            hash,
                            deferred: crate::distribution::deferred::DeferredStore::new(),
                            verify_cursors: crate::distribution::transfer_verifier::VerifyCursorStore::new(),
                        pending_auth: std::collections::HashMap::new(),
                        dead_supervised_rounds:
                            std::collections::HashMap::new(),
                        dead_supervised_round_order:
                            std::collections::VecDeque::new(),
                            attempt_clock: self.attempt_clock.clone(),
                            frag_assemblies:
                                std::collections::HashMap::new(),
                            frag_ready_mains:
                                std::collections::HashMap::new(),
                            frag_ready_auxes:
                                std::collections::HashMap::new(),
                            frag_generation: 0,
                            #[cfg(feature = "test")]
                            test_modes_fault:
                                std::sync::atomic::AtomicU8::new(0),
                            #[cfg(feature = "test")]
                            test_fail_next_note_dead:
                                std::sync::atomic::AtomicU64::new(0),
                            #[cfg(feature = "test")]
                            frag_decode_attempts:
                                std::sync::atomic::AtomicU64::new(0),
                            #[cfg(feature = "test")]
                            frag_expired:
                                std::sync::atomic::AtomicU64::new(0),
                        },
                    )
                    .await?;
                }

                Ok(NodeResponse::Ok)
            }
            NodeMessage::EOLSubject {
                subject_id,
                i_owner,
            } => {
                self.on_event(
                    NodeEvent::EOLSubject {
                        subject_id: subject_id.clone(),
                        i_owner,
                    },
                    ctx,
                )
                .await;
                // No distributor stop here (same as transfers): late
                // syncers still need the history after end of life.

                debug!(
                    msg_type = "EOLSubject",
                    subject_id = %subject_id,
                    i_owner = %i_owner,
                    "EOL confirmed"
                );

                Ok(NodeResponse::Ok)
            }
            NodeMessage::GetGovernances => {
                let mut gov_know = self
                    .known_subjects
                    .iter()
                    .filter(|x| matches!(x.1, SubjectData::Governance { .. }))
                    .map(|x| x.0.clone())
                    .collect::<Vec<DigestIdentifier>>();
                let mut gov_owned = self
                    .owned_subjects
                    .iter()
                    .filter(|x| matches!(x.1, SubjectData::Governance { .. }))
                    .map(|x| x.0.clone())
                    .collect::<Vec<DigestIdentifier>>();
                gov_know.append(&mut gov_owned);

                return Ok(NodeResponse::Governances(gov_know));
            }
            NodeMessage::ICanSendLastLedger(subject_id) => {
                let subject_data = if self.reject_subjects.contains(&subject_id)
                {
                    self.known_subjects.get(&subject_id).cloned()
                } else {
                    self.owned_subjects.get(&subject_id).cloned()
                };

                Ok(NodeResponse::SubjectData(subject_data))
            }
            NodeMessage::GetSubjectData(subject_id) => {
                let data = self.get_subject_data(&subject_id);
                if data.is_none() {
                    debug!(
                        msg_type = "GetSubjectData",
                        subject_id = %subject_id,
                        "Subject not found"
                    );
                } else {
                    debug!(
                        msg_type = "GetSubjectData",
                        subject_id = %subject_id,
                        "Subject data retrieved successfully"
                    );
                }

                Ok(NodeResponse::SubjectData(data))
            }
            NodeMessage::GovernanceTrackers(governance_id) => {
                let trackers = self.governance_trackers(&governance_id);

                debug!(
                    msg_type = "GovernanceTrackers",
                    governance_id = %governance_id,
                    count = trackers.len(),
                    "Governance tracker association check completed"
                );

                Ok(NodeResponse::GovernanceTrackers(trackers))
            }
            NodeMessage::DeleteSubject(subject_id) => {
                self.on_event(
                    NodeEvent::DeleteSubject(subject_id.clone()),
                    ctx,
                )
                .await;
                self.remove_distributor(ctx, &subject_id).await;

                debug!(
                    msg_type = "DeleteSubject",
                    subject_id = %subject_id,
                    "Subject deleted from node state"
                );

                Ok(NodeResponse::Ok)
            }
            NodeMessage::PendingTransfers => {
                let transfers: Vec<TransferSubject> = self
                    .transfer_subjects
                    .iter()
                    .map(|x| TransferSubject {
                        name: x.1.name.clone(),
                        subject_id: x.0.clone(),
                        new_owner: x.1.new_owner.clone(),
                        actual_owner: x.1.actual_owner.clone(),
                    })
                    .collect();

                debug!(
                    msg_type = "PendingTransfers",
                    count = transfers.len(),
                    "Retrieved pending transfers"
                );

                Ok(NodeResponse::PendingTransfers(transfers))
            }
            NodeMessage::RejectTransfer(subject_id) => {
                self.on_event(
                    NodeEvent::RejectTransfer(subject_id.clone()),
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "RejectTransfer",
                    subject_id = %subject_id,
                    "Transfer rejected successfully"
                );

                Ok(NodeResponse::Ok)
            }
            NodeMessage::TransferSubject(data) => {
                let subject_id = data.subject_id.clone();
                self.on_event(NodeEvent::TransferSubject(data), ctx).await;
                // No distributor stop here: after transferring out the
                // node still witnesses and receives distributions for
                // the subject — stopping it wedges inbound sync with
                // "actor not found" retries on the senders' side.

                debug!(
                    msg_type = "TransferSubject",
                    subject_id = %subject_id,
                    "Subject transfer registered successfully"
                );

                Ok(NodeResponse::Ok)
            }
            NodeMessage::ConfirmTransfer(subject_id) => {
                self.on_event(
                    NodeEvent::ConfirmTransfer(subject_id.clone()),
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "ConfirmTransfer",
                    subject_id = %subject_id,
                    "Transfer confirmed between other parties"
                );

                Ok(NodeResponse::Ok)
            }
            NodeMessage::PrepareCleanShutdown => {
                self.on_event(NodeEvent::MarkCleanShutdown, ctx).await;

                debug!(
                    msg_type = "PrepareCleanShutdown",
                    "Clean shutdown marker persisted"
                );

                Ok(NodeResponse::Ok)
            }
            NodeMessage::GovernanceReconciled { governance_id } => {
                // Late reports (governances created after boot, or
                // double reports) are harmless: only the boot set
                // gates per-subject traffic.
                self.pending_reconcile.remove(&governance_id);
                if let Some(pending) =
                    ctx.system().get_helper::<crate::system::PendingReconcile>(
                        "pending_reconcile",
                    )
                {
                    pending.remove(&governance_id);
                }
                if self.pending_reconcile.is_empty() {
                    debug!(
                        msg_type = "GovernanceReconciled",
                        governance_id = %governance_id,
                        "All boot governances reconciled"
                    );
                }

                Ok(NodeResponse::Ok)
            }
            NodeMessage::SignRequest(content) => {
                let content = *content;
                let content_type = match &content {
                    SignTypesNode::EventRequest(_) => "EventRequest",
                    SignTypesNode::ValidationReq(_) => "ValidationReq",
                    SignTypesNode::ValidationRes(_) => "ValidationRes",
                    SignTypesNode::CompilationReq(_) => "CompilationReq",
                    SignTypesNode::CompilationSignature(_) => "CompilationRes",
                    SignTypesNode::EvaluationReq(_) => "EvaluationReq",
                    SignTypesNode::EvaluationSignature(_) => "EvaluationRes",
                    SignTypesNode::ApprovalReq(_) => "ApprovalReq",
                    SignTypesNode::ApprovalRes(_) => "ApprovalRes",
                    SignTypesNode::LedgerSeal(_) => "LedgerSeal",
                    SignTypesNode::SinkDelivery(_) => "SinkDelivery",
                };

                let sign = match content {
                    SignTypesNode::EventRequest(event_req) => {
                        self.sign(&event_req)
                    }
                    SignTypesNode::ValidationReq(validation_req) => {
                        self.sign(&*validation_req)
                    }
                    SignTypesNode::ValidationRes(validation_res) => {
                        self.sign(&validation_res)
                    }
                    SignTypesNode::CompilationReq(compilation_req) => {
                        self.sign(&*compilation_req)
                    }
                    SignTypesNode::CompilationSignature(compilation_res) => {
                        self.sign(&compilation_res)
                    }
                    SignTypesNode::EvaluationReq(evaluation_req) => {
                        self.sign(&*evaluation_req)
                    }
                    SignTypesNode::EvaluationSignature(evaluation_res) => {
                        self.sign(&evaluation_res)
                    }
                    SignTypesNode::ApprovalReq(approval_req) => {
                        self.sign(&approval_req)
                    }
                    SignTypesNode::ApprovalRes(approval_res) => {
                        self.sign(&*approval_res)
                    }
                    SignTypesNode::LedgerSeal(ledger) => self.sign(&ledger),
                    SignTypesNode::SinkDelivery(payload) => self.sign(&payload),
                }
                .map_err(|e| {
                    error!(
                        msg_type = "SignRequest",
                        content_type = content_type,
                        error = %e,
                        "Failed to sign content"
                    );
                    ActorError::FunctionalCritical {
                        description: format!("Can not sign event: {}", e),
                    }
                })?;

                debug!(
                    msg_type = "SignRequest",
                    content_type = content_type,
                    "Content signed successfully"
                );

                Ok(NodeResponse::SignRequest(sign))
            }
            NodeMessage::IOwnerNewOwnerSubject(subject_id) => {
                let i_owner =
                    self.owned_subjects.keys().any(|x| *x == subject_id);

                let i_new_owner = if let Some(data) =
                    self.transfer_subjects.get(&subject_id)
                {
                    Some(data.new_owner == *self.our_key)
                } else {
                    None
                };

                debug!(
                    msg_type = "OwnerPendingSubject",
                    subject_id = %subject_id,
                    i_owner = i_owner,
                    i_new_owner = i_new_owner,
                    "Checked owner/pending status"
                );

                Ok(NodeResponse::IOwnerNewOwner {
                    i_owner,
                    i_new_owner,
                })
            }
        }
    }

    async fn on_event(
        &mut self,
        event: NodeEvent,
        ctx: &mut ActorContext<Self>,
    ) {
        if let Err(e) = self.persist(event, ctx).await {
            error!(
                error = %e,
                "Failed to persist node event"
            );
            ctx.system().crash_system();
        }
    }
}

pub struct InitParamsNode {
    pub key_pair: KeyPair,
    pub public_key: Arc<PublicKey>,
    pub hash: HashAlgorithm,
    pub is_service: bool,
    pub only_clear_events: bool,
    pub ledger_batch_size: u64,
}

#[async_trait]
impl PersistentActor for Node {
    type InitParams = InitParamsNode;
    type State = Self;

    /// Pruned event log: only the latest snapshot plus pending
    /// events touch disk. History nobody replays is deleted with
    /// every snapshot instead of accumulating forever.
    fn prune_events_on_snapshot() -> bool {
        true
    }

    /// The split owned/known is decided in `apply` against this key,
    /// so every replay base (snapshot decode included) must carry
    /// the live one — never the deserialization placeholder.
    fn restore_runtime(
        base: Arc<Self::State>,
        live: &Self::State,
    ) -> Arc<Self::State> {
        let mut out = (*base).clone();
        out.our_key = live.our_key.clone();
        Arc::new(out)
    }

    fn create_initial(params: Self::InitParams) -> Self {
        Self {
            hash: Some(params.hash),
            owner: params.key_pair,
            our_key: params.public_key,
            is_service: params.is_service,
            only_clear_events: params.only_clear_events,
            ledger_batch_size: params.ledger_batch_size,
            owned_subjects: HashMap::new(),
            known_subjects: HashMap::new(),
            transfer_subjects: HashMap::new(),
            reject_subjects: HashSet::new(),
            dirty_shutdown: true,
            pending_reconcile: HashSet::new(),
            attempt_clock: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Change node state.
    fn apply(
        state: Arc<Self::State>,
        event: &Self::Event,
    ) -> Result<Arc<Self::State>, ActorError> {
        let mut state = Arc::clone(&state);
        let inner = Arc::make_mut(&mut state);
        match event {
            NodeEvent::EOLSubject {
                subject_id,
                i_owner,
            } => {
                inner.eol(subject_id.clone(), *i_owner);
                debug!(
                    event_type = "EOLSubject",
                    subject_id = %subject_id,
                    i_owner = &i_owner,
                    "Applied eol"
                );
            }
            NodeEvent::ConfirmTransfer(subject_id) => {
                inner.confirm_transfer(subject_id.clone());
                debug!(
                    event_type = "ConfirmTransfer",
                    subject_id = %subject_id,
                    "Applied transfer confirmation"
                );
            }
            NodeEvent::RegisterSubject {
                subject_id,
                data,
                owner,
            } => {
                inner.register_subject(
                    subject_id.clone(),
                    owner.clone(),
                    data.clone(),
                );
                debug!(
                    event_type = "RegisterSubject",
                    subject_id = %subject_id,
                    owner = %owner,
                    "Applied subject registration"
                );
            }
            NodeEvent::DeleteSubject(subject_id) => {
                inner.delete_subject(subject_id);
                debug!(
                    event_type = "DeleteSubject",
                    subject_id = %subject_id,
                    "Applied subject deletion"
                );
            }
            NodeEvent::RejectTransfer(subject_id) => {
                inner.delete_transfer(subject_id);
                debug!(
                    event_type = "RejectTransfer",
                    subject_id = %subject_id,
                    "Applied transfer rejection"
                );
            }
            NodeEvent::TransferSubject(transfer) => {
                inner.transfer_subject(transfer.clone());
                debug!(
                    event_type = "TransferSubject",
                    subject_id = %transfer.subject_id,
                    new_owner = %transfer.new_owner,
                    "Applied subject transfer"
                );
            }
            NodeEvent::MarkCleanShutdown => {
                inner.dirty_shutdown = false;
                debug!(
                    event_type = "MarkCleanShutdown",
                    "Applied clean shutdown marker"
                );
            }
            NodeEvent::MarkDirtyBoot => {
                inner.dirty_shutdown = true;
                debug!(
                    event_type = "MarkDirtyBoot",
                    "Applied dirty boot marker"
                );
            }
        };

        Ok(state)
    }

    fn state(&self) -> Arc<Self::State> {
        Arc::new(self.clone())
    }

    fn set_state(&mut self, state: Arc<Self::State>) {
        let state = &*state;
        self.owned_subjects.clone_from(&state.owned_subjects);
        self.known_subjects.clone_from(&state.known_subjects);
        self.transfer_subjects.clone_from(&state.transfer_subjects);
        self.reject_subjects.clone_from(&state.reject_subjects);
        self.dirty_shutdown = state.dirty_shutdown;
    }
}

#[async_trait]
impl Storable for Node {}

async fn populate_sink_registry(
    registry: &ActorRef<SinkRegistry>,
    sinks: &[crate::config::SinkConfigEntry],
) -> Result<(), ActorError> {
    use std::collections::HashSet;

    let mut seen = HashSet::new();
    let mut seen_normalized: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut config_names = HashSet::new();
    for entry in sinks {
        let crate::config::SinkTarget::Schema {
            schema_id,
            governance_id,
        } = &entry.target;
        for server in &entry.servers {
            if !seen.insert(server.server.clone()) {
                let msg = format!(
                    "duplicate sink name '{}' in configuration",
                    server.server
                );
                error!(
                    msg_type = "SinkRegistry",
                    server = %server.server,
                    "duplicate sink name in configuration"
                );
                return Err(ActorError::Functional { description: msg });
            }
            // Credential variables are derived from the normalized
            // name: distinct raw names colliding here would silently
            // share `AVE_SINK_*` secrets across sinks.
            let normalized =
                crate::sink::delivery::normalized_sink_name(&server.server);
            if let Some(first) = seen_normalized.get(&normalized) {
                let msg = format!(
                    "sink names '{first}' and '{}' share one credential name",
                    server.server
                );
                error!(
                    msg_type = "SinkRegistry",
                    first = %first,
                    second = %server.server,
                    normalized = %normalized,
                    "sink credential names collide"
                );
                return Err(ActorError::Functional { description: msg });
            }
            seen_normalized.insert(normalized, server.server.clone());
            config_names.insert(server.server.clone());
            registry
                .tell(SinkRegistryMessage::RegisterSink {
                    name: server.server.clone(),
                    schema_id: schema_id.clone(),
                    governance_id: governance_id.clone(),
                    from_config: true,
                })
                .await?;
        }
    }

    // Mark any previously-configured sinks that are no longer present as
    // residuals (from_config=false) so operators can still inspect and clean
    // them up. Sinks that have no persisted state will typically be removed by
    // safe-mode cleanup; until then they remain visible in the registry.
    let existing = match registry
        .ask(SinkRegistryMessage::GetSinkRegistry)
        .await?
    {
        SinkRegistryResponse::Registry(registrations) => registrations,
        other => {
            error!(response = ?other, "Unexpected response from SinkRegistry");
            return Err(ActorError::UnexpectedResponse {
                path: ActorPath::from("/user/node/sink_registry"),
                expected: "Registry".to_owned(),
            });
        }
    };
    for reg in existing {
        if !config_names.contains(&reg.name) && reg.from_config {
            registry
                .tell(SinkRegistryMessage::RegisterSink {
                    name: reg.name,
                    schema_id: reg.schema_id,
                    governance_id: reg.governance_id,
                    from_config: false,
                })
                .await?;
        }
    }

    Ok(())
}
