use async_trait::async_trait;
use ave_actors::PersistentActor;
use ave_actors::{
    Actor, ActorContext, ActorError, ActorPath, Event, Handler, Message,
};
use ave_common::bridge::request::EventRequestType;
use ave_common::governance::GovernanceEvent;
use ave_common::identity::{
    DigestIdentifier, HashAlgorithm, PublicKey, Signed, hash_borsh,
};
use ave_common::request::EventRequest;
use ave_common::response::RequestState;
use ave_common::{Namespace, SchemaType, ValueWrapper};
use ave_network::ComunicateInfo;
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::fs;
use tracing::{Span, debug, error, info, info_span, warn};

use crate::approval::request::ApprovalReq;
use crate::approval::{Approval, ApprovalMessage};
use crate::compilation::{
    needs_compilation_evidence, payload_contract_sources, schemas_to_compile,
};
use crate::distribution::{
    Distribution, DistributionMessage, DistributionType,
};
use crate::evaluation::request::{EvalWorkerContext, EvaluateData};
use crate::evaluation::response::EvaluatorResponse;
use crate::governance::contract_register::{
    ContractRegister, ContractRegisterMessage,
};
use crate::governance::data::GovernanceData;
use crate::governance::model::{
    HashThisRole, ProtocolTypes, Quorum, RoleTypes, WitnessesData,
};
use crate::governance::role_register::RoleDataRegister;
use crate::helpers::network::{delivery_of, service::NetworkSender};
use crate::metrics::try_core_metrics;
use crate::model::common::distribution_plan::build_tracker_event_distribution_plan;
use crate::model::common::node::{SignTypesNode, get_sign, get_subject_data};
use crate::model::common::subject::{
    acquire_subject, create_subject, get_gov, get_gov_sn, get_init_state,
    get_last_ledger_event, get_members, get_metadata, get_quorum_and_signers,
    get_schema_viewpoints, get_signers, get_version, get_witnesses, has_role,
    make_obsolete, update_ledger,
};
use crate::model::common::{purge_storage, send_to_tracking};
use crate::model::event::{
    ApprovalData, CompilationData, EvaluationData, Ledger, LedgerSeal,
    Protocols, ValidationData,
};
use crate::node::SubjectData;
use crate::request::error::RequestManagerError;
use crate::request::tracking::RequestTrackingMessage;
use crate::request::{
    MANUAL_ABORT_ERROR, RequestHandler, RequestHandlerMessage,
};
use crate::subject::Metadata;
use crate::system::ConfigHelper;

use crate::validation::request::{ActualProtocols, LastData, ValidationReq};
use crate::validation::worker::CurrentRequestRoles;
use crate::{
    ActorMessage, NetworkMessage, Validation, ValidationMessage,
    auth::{SubjectAccess, SubjectAccessMessage, SubjectAccessResponse},
    compilation::{Compilation, CompilationMessage, request::CompilationReq},
    db::Storable,
    evaluation::{Evaluation, EvaluationMessage, request::EvaluationReq},
    model::common::crash_system,
    update::{Update, UpdateMessage, UpdateNew, UpdateType},
};

use super::{
    reboot::{Reboot, RebootMessage},
    types::{
        CompileEvidence, DistributionPlanEntry, DistributionPlanMode,
        ReqManInitMessage, RequestManagerState,
    },
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestManager {
    #[serde(skip)]
    helpers: Option<(HashAlgorithm, Arc<NetworkSender>)>,
    #[serde(skip)]
    our_key: Arc<PublicKey>,
    #[serde(skip)]
    id: DigestIdentifier,
    #[serde(skip)]
    subject_id: DigestIdentifier,
    #[serde(skip)]
    governance_id: Option<DigestIdentifier>,
    #[serde(skip)]
    retry_timeout: u64,
    #[serde(skip)]
    retry_diff: u64,
    #[serde(skip)]
    request_started_at: Option<Instant>,
    #[serde(skip)]
    current_phase: Option<&'static str>,
    #[serde(skip)]
    current_phase_started_at: Option<Instant>,
    /// Watchdog generation: bumped on every phase arming so stale
    /// timers die quietly. Never persisted (runtime only).
    #[serde(skip)]
    watchdog_generation: u64,
    /// Budget seconds of the currently armed watchdog, for the
    /// incident record. Never persisted (runtime only).
    #[serde(skip)]
    watchdog_budget_secs: u64,
    /// Live watchdog timer, cancelled on every re-arm so stale timers
    /// never linger for hours. Never persisted (runtime only); the
    /// generation guard stays as backstop for in-flight fires.
    #[serde(skip)]
    watchdog_timer: Option<ave_actors::TimerKey>,
    /// Durability mode: governance requests persist every event,
    /// tracker requests persist only the two recovery checkpoints
    /// (request intake and post-validation ledger) and apply the rest
    /// in memory. Set from init params at spawn and at boot, and
    /// carried in snapshots so a restored manager keeps its mode.
    durable: bool,
    command: ReqManInitMessage,
    request: Option<Arc<Signed<EventRequest>>>,
    state: RequestManagerState,
    version: u64,
}

#[derive(Debug, Clone)]
pub enum RebootType {
    Normal,
    Diff,
    TimeOut,
}

pub struct InitRequestManager {
    pub our_key: Arc<PublicKey>,
    pub subject_id: DigestIdentifier,
    pub governance_id: Option<DigestIdentifier>,
    pub helpers: (HashAlgorithm, Arc<NetworkSender>),
    /// False for tracker requests: only checkpoint events touch disk.
    pub durable: bool,
}

impl BorshSerialize for RequestManager {
    fn serialize<W: std::io::Write>(
        &self,
        writer: &mut W,
    ) -> std::io::Result<()> {
        BorshSerialize::serialize(&self.command, writer)?;
        BorshSerialize::serialize(&self.state, writer)?;
        BorshSerialize::serialize(&self.version, writer)?;
        BorshSerialize::serialize(&self.request, writer)?;
        BorshSerialize::serialize(&self.durable, writer)?;

        Ok(())
    }
}

impl BorshDeserialize for RequestManager {
    fn deserialize_reader<R: std::io::Read>(
        reader: &mut R,
    ) -> std::io::Result<Self> {
        // Deserialize the persisted fields
        let command = ReqManInitMessage::deserialize_reader(reader)?;
        let state = RequestManagerState::deserialize_reader(reader)?;
        let version = u64::deserialize_reader(reader)?;
        let request =
            Option::<Arc<Signed<EventRequest>>>::deserialize_reader(reader)?;
        let durable = bool::deserialize_reader(reader)?;

        let our_key = Arc::new(PublicKey::default());
        let subject_id = DigestIdentifier::default();
        let id = DigestIdentifier::default();

        Ok(Self {
            retry_diff: 0,
            retry_timeout: 0,
            request_started_at: None,
            current_phase: None,
            current_phase_started_at: None,
            watchdog_generation: 0,
            watchdog_budget_secs: 0,
            watchdog_timer: None,
            helpers: None,
            our_key,
            id,
            subject_id,
            governance_id: None,
            durable,
            command,
            request,
            state,
            version,
        })
    }
}

impl RequestManager {
    fn retry_seconds_for_attempt(schedule: &[u64], attempt: u64) -> u64 {
        let default = schedule.last().copied().unwrap_or(1).max(1);
        let idx = attempt.saturating_sub(1) as usize;
        schedule.get(idx).copied().unwrap_or(default).max(1)
    }

    fn begin_request_metrics(&mut self) {
        self.request_started_at = Some(Instant::now());
        self.current_phase = None;
        self.current_phase_started_at = None;

        if let Some(metrics) = try_core_metrics() {
            metrics.observe_request_started();
        }
    }

    fn ensure_request_metrics_started(&mut self) {
        if self.request_started_at.is_none() {
            self.request_started_at = Some(Instant::now());
        }
    }

    fn start_phase_metrics(&mut self, phase: &'static str) {
        self.ensure_request_metrics_started();
        self.finish_phase_metrics();
        self.current_phase = Some(phase);
        self.current_phase_started_at = Some(Instant::now());
    }

    /// Arms the phase watchdog: a generation-guarded timer that fires
    /// after `budget` to catch a silently stuck phase. Every arming
    /// cancels the previous timer outright; the generation guard
    /// stays as backstop for an already-firing timer. The fire
    /// handler re-checks generation plus phase state, so
    /// a slow-but-advancing request can never trip it spuriously —
    /// only a phase that produced nothing for its whole worst-case
    /// budget fires, and then it only diagnoses + reboots.
    fn arm_watchdog(
        &mut self,
        ctx: &ActorContext<Self>,
        phase: &'static str,
        budget: std::time::Duration,
    ) -> Result<(), RequestManagerError> {
        self.watchdog_generation = self.watchdog_generation.wrapping_add(1);
        self.watchdog_budget_secs = budget.as_secs();
        if let Some(timer) = self.watchdog_timer.take() {
            ctx.cancel_timer(timer);
        }
        let timer = ctx.schedule_once(
            budget,
            RequestManagerMessage::WatchdogFire {
                generation: self.watchdog_generation,
                phase,
            },
        )?;
        self.watchdog_timer = Some(timer);
        Ok(())
    }

    /// Handles an expired watchdog timer: stale generations and
    /// already-moved-on phases die quietly; a live one records a
    /// system incident OUTSIDE the ledger and reboots visibly. Never
    /// commits, never aborts with a verdict.
    async fn handle_watchdog_fire(
        &mut self,
        ctx: &mut ActorContext<Self>,
        generation: u64,
        phase: &'static str,
    ) -> Result<(), ActorError> {
        if generation != self.watchdog_generation {
            return Ok(());
        }
        if self.current_phase != Some(phase) {
            return Ok(());
        }
        let elapsed = self
            .current_phase_started_at
            .map(|started| started.elapsed())
            .unwrap_or_default();
        let governance_id = self
            .governance_id
            .as_ref()
            .unwrap_or(&self.subject_id)
            .clone();
        if let Some(metrics) = try_core_metrics() {
            metrics.observe_protocol_event("watchdog", phase);
        }
        tracing::warn!(
            msg_type = "WatchdogFire",
            request_id = %self.id,
            phase = %phase,
            elapsed_secs = elapsed.as_secs(),
            "Request phase produced nothing for its whole worst-case budget; recording incident and rebooting"
        );
        if let Err(error) = send_to_tracking(
            ctx,
            crate::request::tracking::RequestTrackingMessage::WatchdogIncident {
                request_id: self.id.clone(),
                subject_id: self
                    .governance_id
                    .as_ref()
                    .unwrap_or(&self.subject_id)
                    .clone(),
                gov_version: self.version,
                who: (*self.our_key).clone(),
                detail: crate::watchdog::incident_detail(
                    phase,
                    self.watchdog_budget_secs,
                    elapsed.as_secs(),
                    &self.id,
                    self.version,
                ),
                phase,
                expected_secs: self.watchdog_budget_secs,
                elapsed_secs: elapsed.as_secs(),
                node_version: env!("CARGO_PKG_VERSION").to_owned(),
                timestamp_nanos: ave_common::identity::TimeStamp::now()
                    .as_nanos(),
            },
        )
        .await
        {
            tracing::warn!(
                msg_type = "WatchdogFire",
                error = %error,
                "Failed to publish watchdog incident"
            );
        }
        self.reboot(ctx, RebootType::TimeOut, governance_id)
            .await
            .map_err(|e| ActorError::Functional {
                description: format!("watchdog reboot failed: {e}"),
            })?;
        Ok(())
    }

    fn finish_phase_metrics(&mut self) {
        let Some(phase) = self.current_phase.take() else {
            self.current_phase_started_at = None;
            return;
        };
        let Some(started_at) = self.current_phase_started_at.take() else {
            return;
        };

        if let Some(metrics) = try_core_metrics() {
            metrics.observe_request_phase(phase, started_at.elapsed());
        }
    }

    fn finish_request_metrics(&mut self, result: &'static str) {
        self.finish_phase_metrics();

        if let Some(started_at) = self.request_started_at.take()
            && let Some(metrics) = try_core_metrics()
        {
            metrics.observe_request_terminal(result, started_at.elapsed());
        }
    }

    //////// COMPILE
    async fn build_compilation(
        &mut self,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), RequestManagerError> {
        let Some(request) = self.request.clone() else {
            return Err(RequestManagerError::RequestNotSet);
        };

        self.on_event(
            RequestManagerEvent::UpdateState {
                state: Box::new(RequestManagerState::Compilation),
            },
            ctx,
        )
        .await;

        let metadata = self.check_data_eval(ctx, &request).await?;

        let (signed_compilation_req, quorum, signers, state) =
            self.build_request_compile(ctx, &metadata, &request).await?;

        if signers.is_empty() {
            warn!(
                msg_type = "NoCompilers",
                request_id = %self.id,
                schema_id = %metadata.schema_id,
                "No compilers available for schema"
            );

            return Err(RequestManagerError::NoCompilersAvailable {
                schema_id: metadata.schema_id.to_string(),
                governance_id: signed_compilation_req
                    .content()
                    .governance_id
                    .clone(),
            });
        }

        self.run_compilation(
            ctx,
            signed_compilation_req,
            quorum,
            signers,
            state,
        )
        .await
    }

    async fn build_request_compile(
        &self,
        ctx: &mut ActorContext<Self>,
        metadata: &Metadata,
        request: &Signed<EventRequest>,
    ) -> Result<
        (
            Signed<CompilationReq>,
            Quorum,
            HashSet<PublicKey>,
            GovernanceData,
        ),
        RequestManagerError,
    > {
        let state = GovernanceData::try_from(metadata.properties.clone())?;

        let (signers, quorum) = state.get_quorum_and_signers(
            ProtocolTypes::Compilation,
            &metadata.schema_id,
            metadata.namespace.clone(),
        )?;

        let compile_req = CompilationReq {
            event_request: Arc::new(request.clone()),
            governance_id: metadata.governance_id.clone(),
            sn: metadata.sn + 1,
            gov_version: state.version,
            pin: crate::compilation::request::effective_pin(
                request.content(),
                &state.toolchain,
            ),
        };

        let signature = get_sign(
            ctx,
            SignTypesNode::CompilationReq(Box::new(compile_req.clone())),
        )
        .await?;

        let signed_compilation_req: Signed<CompilationReq> =
            Signed::from_parts(compile_req, signature);

        Ok((signed_compilation_req, quorum, signers, state))
    }

    async fn run_compilation(
        &mut self,
        ctx: &mut ActorContext<Self>,
        request: Signed<CompilationReq>,
        quorum: Quorum,
        signers: HashSet<PublicKey>,
        state: GovernanceData,
    ) -> Result<(), RequestManagerError> {
        let Some((hash, network)) = self.helpers.clone() else {
            return Err(RequestManagerError::HelpersNotInitialized);
        };

        self.start_phase_metrics(crate::watchdog::PHASE_COMPILATION);
        // Watchdog from this phase's own worst case: stuck builds
        // can not outlive it silently.
        let schemas = match request.content().event_request.content() {
            EventRequest::Fact(fact) => schemas_to_compile(&fact.payload)
                .map(|set| set.len())
                .unwrap_or(1) as u32,
            _ => 1,
        };
        self.arm_watchdog(
            ctx,
            crate::watchdog::PHASE_COMPILATION,
            crate::watchdog::budget_for_compilation(schemas),
        )?;
        debug!(
            msg_type = "PhaseStart",
            phase = "compilation",
            request_id = %self.id,
            "Init compilation"
        );
        let child = ctx
            .create_child(
                "compilation",
                Compilation::new(
                    self.our_key.clone(),
                    request,
                    quorum,
                    state,
                    hash,
                    network,
                ),
            )
            .await?;

        child
            .tell(CompilationMessage::Create {
                request_id: self.id.clone(),
                version: self.version,
                signers,
            })
            .await?;

        send_to_tracking(
            ctx,
            RequestTrackingMessage::UpdateState {
                request_id: self.id.clone(),
                state: RequestState::Compilation,
            },
        )
        .await?;

        Ok(())
    }

    //////// EVAL
    async fn build_evaluation(
        &mut self,
        ctx: &mut ActorContext<Self>,
        compile: Option<Box<CompileEvidence>>,
    ) -> Result<(), RequestManagerError> {
        let Some(request) = self.request.clone() else {
            return Err(RequestManagerError::RequestNotSet);
        };

        self.on_event(
            RequestManagerEvent::UpdateState {
                state: Box::new(RequestManagerState::Evaluation { compile }),
            },
            ctx,
        )
        .await;

        let metadata = self.check_data_eval(ctx, &request).await?;

        let (
            signed_evaluation_req,
            quorum,
            signers,
            init_state,
            tracker_context,
        ) = self.build_request_eval(ctx, &metadata, &request).await?;

        if signers.is_empty() {
            warn!(
                msg_type = "NoEvaluators",
                request_id = %self.id,
                schema_id = %metadata.schema_id,
                "No evaluators available for schema"
            );

            return Err(RequestManagerError::NoEvaluatorsAvailable {
                schema_id: metadata.schema_id.to_string(),
                governance_id: signed_evaluation_req
                    .content()
                    .governance_id
                    .clone(),
            });
        }

        self.run_evaluation(
            ctx,
            signed_evaluation_req.clone(),
            quorum,
            init_state,
            tracker_context,
            signers,
        )
        .await
    }

    // revisado
    const fn needs_subject_manager(&self) -> bool {
        self.governance_id.is_some()
    }

    fn requester_id(&self) -> String {
        self.id.to_string()
    }

    async fn build_distribution_plan(
        &self,
        ctx: &mut ActorContext<Self>,
        validation_req: &ValidationReq,
        governance_data: Option<&GovernanceData>,
    ) -> Result<Vec<DistributionPlanEntry>, RequestManagerError> {
        let mut plan: HashMap<PublicKey, DistributionPlanMode> = HashMap::new();

        match validation_req {
            ValidationReq::Create { event_request, .. } => {
                let EventRequest::Create(create) = event_request.content()
                else {
                    return Err(
                        RequestManagerError::InvalidEventRequestForEvaluation,
                    );
                };

                if create.schema_id.is_gov() {
                    return Ok(Vec::new());
                }

                let witnesses = get_witnesses(
                    ctx,
                    &create.governance_id,
                    WitnessesData::Schema {
                        creator: event_request.signature().signer.clone(),
                        schema_id: create.schema_id.clone(),
                        namespace: create.namespace.clone(),
                    },
                )
                .await?;

                for witness in witnesses {
                    plan.insert(witness, DistributionPlanMode::Clear);
                }
            }
            ValidationReq::Event {
                actual_protocols,
                event_request,
                metadata,
                ..
            } => {
                if metadata.schema_id.is_gov() {
                    return Ok(Vec::new());
                }

                let Some(governance_data) = governance_data else {
                    return Err(RequestManagerError::ActorError(
                        ActorError::FunctionalCritical {
                            description:
                                "Missing governance data for distribution plan"
                                    .to_owned(),
                        },
                    ));
                };
                let protocols_success = actual_protocols.is_success(false);

                return build_tracker_event_distribution_plan(
                    governance_data,
                    event_request.content(),
                    metadata,
                    protocols_success,
                )
                .map_err(|description| {
                    RequestManagerError::ActorError(
                        ActorError::FunctionalCritical { description },
                    )
                });
            }
        }

        Ok(plan
            .into_iter()
            .map(|(node, mode)| DistributionPlanEntry { node, mode })
            .collect())
    }

    async fn check_data_eval(
        &self,
        ctx: &mut ActorContext<Self>,
        request: &Signed<EventRequest>,
    ) -> Result<Metadata, RequestManagerError> {
        let (subject_id, confirm) = match request.content().clone() {
            EventRequest::Fact(event) => (event.subject_id, false),
            EventRequest::Transfer(event) => (event.subject_id, false),
            EventRequest::Confirm(event) => (event.subject_id, true),
            _ => {
                return Err(
                    RequestManagerError::InvalidEventRequestForEvaluation,
                );
            }
        };

        let lease = acquire_subject(
            ctx,
            &self.subject_id,
            self.requester_id(),
            None,
            self.needs_subject_manager(),
        )
        .await?;
        let metadata = get_metadata(ctx, &subject_id).await;
        lease.finish(ctx).await?;
        let metadata = metadata?;

        if confirm && !metadata.schema_id.is_gov() {
            return Err(RequestManagerError::ConfirmNotEvaluableForTracker);
        }

        Ok(metadata)
    }

    async fn get_governance_data(
        &self,
        ctx: &mut ActorContext<Self>,
    ) -> Result<GovernanceData, RequestManagerError> {
        let governance_id =
            self.governance_id.as_ref().unwrap_or(&self.subject_id);
        Ok(get_gov(ctx, governance_id).await?)
    }

    async fn build_request_eval(
        &self,
        ctx: &mut ActorContext<Self>,
        metadata: &Metadata,
        request: &Signed<EventRequest>,
    ) -> Result<
        (
            Signed<EvaluationReq>,
            Quorum,
            HashSet<PublicKey>,
            Option<ValueWrapper>,
            EvalWorkerContext,
        ),
        RequestManagerError,
    > {
        let is_gov = metadata.schema_id.is_gov();

        let request_type = EventRequestType::from(request.content());
        let (evaluate_data, init_state, tracker_context) =
            match (is_gov, request_type.clone()) {
                (true, EventRequestType::Fact) => {
                    let state =
                        GovernanceData::try_from(metadata.properties.clone())?;
                    (
                        EvaluateData::GovFact { state },
                        None,
                        EvalWorkerContext::default(),
                    )
                }
                (true, EventRequestType::Transfer) => {
                    let state =
                        GovernanceData::try_from(metadata.properties.clone())?;
                    (
                        EvaluateData::GovTransfer { state },
                        None,
                        EvalWorkerContext::default(),
                    )
                }
                (true, EventRequestType::Confirm) => {
                    let state =
                        GovernanceData::try_from(metadata.properties.clone())?;
                    (
                        EvaluateData::GovConfirm { state },
                        None,
                        EvalWorkerContext::default(),
                    )
                }
                (false, EventRequestType::Fact) => {
                    let init_state = get_init_state(
                        ctx,
                        &metadata.governance_id,
                        metadata.schema_id.clone(),
                    )
                    .await?;
                    let (issuers, issuer_any) = get_signers(
                        ctx,
                        &metadata.governance_id,
                        RoleTypes::Issuer,
                        metadata.schema_id.clone(),
                        metadata.namespace.clone(),
                    )
                    .await?;
                    let schema_viewpoints = get_schema_viewpoints(
                        ctx,
                        &metadata.governance_id,
                        metadata.schema_id.clone(),
                    )
                    .await?;
                    let Some(schema_viewpoints) = schema_viewpoints else {
                        return Err(RequestManagerError::Governance(
                            crate::governance::error::GovernanceError::
                                SchemaDoesNotExist {
                                    schema_id: metadata.schema_id.to_string(),
                                },
                        ));
                    };
                    let tracker_context = EvalWorkerContext::TrackerFact {
                        issuers: issuers.into_iter().collect(),
                        issuer_any,
                        schema_viewpoints,
                    };

                    (
                        EvaluateData::TrackerSchemasFact {
                            state: metadata.properties.clone(),
                        },
                        init_state,
                        tracker_context,
                    )
                }
                (false, EventRequestType::Transfer) => {
                    let members = get_members(ctx, &metadata.governance_id)
                        .await?
                        .values()
                        .cloned()
                        .collect::<BTreeSet<PublicKey>>();
                    let (creator_signers, _) = get_signers(
                        ctx,
                        &metadata.governance_id,
                        RoleTypes::Creator,
                        metadata.schema_id.clone(),
                        metadata.namespace.clone(),
                    )
                    .await?;
                    let creators = creator_signers
                        .into_iter()
                        .map(|creator| {
                            (
                                creator,
                                BTreeSet::from([metadata.namespace.clone()]),
                            )
                        })
                        .collect::<BTreeMap<PublicKey, BTreeSet<Namespace>>>();
                    let tracker_context = EvalWorkerContext::TrackerTransfer {
                        members,
                        creators,
                    };

                    (
                        EvaluateData::TrackerSchemasTransfer {
                            state: metadata.properties.clone(),
                        },
                        None,
                        tracker_context,
                    )
                }
                _ => {
                    warn!(
                        msg_type = "BadEvalReq",
                        request_id = %self.id,
                        is_gov = is_gov,
                        request_type = ?request_type,
                        "Invalid event request type for evaluation state"
                    );
                    return Err(
                        RequestManagerError::InvalidEventRequestForEvaluation,
                    );
                }
            };

        let (signers, quorum, gov_version) = if is_gov {
            let governance_data =
                GovernanceData::try_from(metadata.properties.clone())?;
            let (signers, quorum) = governance_data.get_quorum_and_signers(
                ProtocolTypes::Evaluation,
                &metadata.schema_id,
                metadata.namespace.clone(),
            )?;
            (signers, quorum, governance_data.version)
        } else {
            let (signers, quorum) = get_quorum_and_signers(
                ctx,
                &metadata.governance_id,
                ProtocolTypes::Evaluation,
                metadata.schema_id.clone(),
                metadata.namespace.clone(),
            )
            .await?;
            let gov_version = get_version(ctx, &metadata.governance_id).await?;
            (signers, quorum, gov_version)
        };

        let eval_req = EvaluationReq {
            event_request: Arc::new(request.clone()),
            data: evaluate_data,
            sn: metadata.sn + 1,
            gov_version,
            namespace: metadata.namespace.clone(),
            schema_id: metadata.schema_id.clone(),
            signer: (*self.our_key).clone(),
            signer_is_owner: *self.our_key == request.signature().signer,
            governance_id: metadata.governance_id.clone(),
        };

        let signature = get_sign(
            ctx,
            SignTypesNode::EvaluationReq(Box::new(eval_req.clone())),
        )
        .await?;

        let signed_evaluation_req: Signed<EvaluationReq> =
            Signed::from_parts(eval_req, signature);
        Ok((
            signed_evaluation_req,
            quorum,
            signers,
            init_state,
            tracker_context,
        ))
    }

    async fn run_evaluation(
        &mut self,
        ctx: &mut ActorContext<Self>,
        request: Signed<EvaluationReq>,
        quorum: Quorum,
        init_state: Option<ValueWrapper>,
        context: EvalWorkerContext,
        signers: HashSet<PublicKey>,
    ) -> Result<(), RequestManagerError> {
        let Some((hash, network)) = self.helpers.clone() else {
            return Err(RequestManagerError::HelpersNotInitialized);
        };

        self.start_phase_metrics(crate::watchdog::PHASE_EVALUATION);
        self.arm_watchdog(
            ctx,
            crate::watchdog::PHASE_EVALUATION,
            crate::watchdog::budget_for_evaluation(signers.len() as u32),
        )?;
        debug!(
            msg_type = "PhaseStart",
            phase = "evaluation",
            request_id = %self.id,
            "Init evaluation"
        );
        let child = ctx
            .create_child(
                "evaluation",
                Evaluation::new(
                    self.our_key.clone(),
                    request,
                    quorum,
                    init_state,
                    context,
                    hash,
                    network,
                ),
            )
            .await?;

        child
            .tell(EvaluationMessage::Create {
                request_id: self.id.clone(),
                version: self.version,
                signers,
            })
            .await?;

        send_to_tracking(
            ctx,
            RequestTrackingMessage::UpdateState {
                request_id: self.id.clone(),
                state: RequestState::Evaluation,
            },
        )
        .await?;

        Ok(())
    }
    //////// APPROVE
    ////////////////////////////////////////////////
    /// Builds and signs the approval request that the validators will
    /// carry to the approvers. The window (`issued_at`/`deadline`) is
    /// anchored here and immutable from then on.
    async fn build_request_appro(
        &self,
        ctx: &mut ActorContext<Self>,
        eval_req: EvaluationReq,
        evaluator_res: EvaluatorResponse,
    ) -> Result<Signed<ApprovalReq>, RequestManagerError> {
        let approval_config = ctx
            .system()
            .get_helper::<ConfigHelper>("config")
            .map(|config| config.approval)
            .ok_or_else(|| {
                RequestManagerError::ActorError(ActorError::Helper {
                    name: "config".to_owned(),
                    reason: "Not found".to_owned(),
                })
            })?;

        let now = ave_common::identity::TimeStamp::now();
        let request = ApprovalReq {
            subject_id: self.subject_id.clone(),
            sn: eval_req.sn,
            gov_version: eval_req.gov_version,
            patch: evaluator_res.patch,
            signer: eval_req.signer,
            issued_at: now,
            deadline: ave_common::identity::TimeStamp::from_nanos(
                now.as_nanos().saturating_add(
                    approval_config
                        .min_window_secs
                        .saturating_mul(1_000_000_000),
                ),
            ),
        };

        let signature =
            get_sign(ctx, SignTypesNode::ApprovalReq(request.clone())).await?;

        let signed_approval_req: Signed<ApprovalReq> =
            Signed::from_parts(request, signature);

        Ok(signed_approval_req)
    }

    //////// VALI
    ////////////////////////////////////////////////
    async fn build_validation_req(
        &mut self,
        ctx: &mut ActorContext<Self>,
        compile: Option<CompileEvidence>,
        eval: Option<(EvaluationReq, EvaluationData)>,
        appro_data: Option<ApprovalData>,
    ) -> Result<
        (
            Signed<ValidationReq>,
            Quorum,
            HashSet<PublicKey>,
            Option<ValueWrapper>,
            CurrentRequestRoles,
        ),
        RequestManagerError,
    > {
        let (
            vali_req,
            quorum,
            signers,
            init_state,
            current_request_roles,
            schema_id,
            governance_data,
        ) = self
            .build_validation_data(ctx, compile, eval, appro_data)
            .await?;

        if signers.is_empty() {
            let governance_id = vali_req.get_governance_id().map_err(|error| {
                error!(
                    request_id = %self.id,
                    schema_id = %schema_id,
                    error = %error,
                    "Validation request has invalid governance_id"
                );
                RequestManagerError::ActorError(
                    ActorError::FunctionalCritical {
                        description: format!(
                            "Validation request has invalid governance_id: {}",
                            error
                        ),
                    },
                )
            })?;

            warn!(
                request_id = %self.id,
                schema_id = %schema_id,
                "No validators available for schema"
            );

            return Err(RequestManagerError::NoValidatorsAvailable {
                schema_id: schema_id.to_string(),
                governance_id,
            });
        }

        let signature = get_sign(
            ctx,
            SignTypesNode::ValidationReq(Box::new(vali_req.clone())),
        )
        .await?;

        let distribution_plan = self
            .build_distribution_plan(ctx, &vali_req, governance_data.as_ref())
            .await?;

        let signed_validation_req: Signed<ValidationReq> =
            Signed::from_parts(vali_req, signature);

        self.on_event(
            RequestManagerEvent::UpdateState {
                state: Box::new(RequestManagerState::Validation {
                    request: Box::new(signed_validation_req.clone()),
                    quorum: quorum.clone(),
                    init_state: init_state.clone(),
                    current_request_roles: current_request_roles.clone(),
                    signers: signers.clone(),
                    distribution_plan: distribution_plan.clone(),
                }),
            },
            ctx,
        )
        .await;

        Ok((
            signed_validation_req,
            quorum,
            signers,
            init_state,
            current_request_roles,
        ))
    }

    async fn build_validation_data(
        &self,
        ctx: &mut ActorContext<Self>,
        compile: Option<CompileEvidence>,
        eval: Option<(EvaluationReq, EvaluationData)>,
        appro_data: Option<ApprovalData>,
    ) -> Result<
        (
            ValidationReq,
            Quorum,
            HashSet<PublicKey>,
            Option<ValueWrapper>,
            CurrentRequestRoles,
            SchemaType,
            Option<GovernanceData>,
        ),
        RequestManagerError,
    > {
        let Some(request) = self.request.clone() else {
            return Err(RequestManagerError::RequestNotSet);
        };

        if let EventRequest::Create(create) = request.content() {
            if create.schema_id.is_gov() {
                let governance_data =
                    GovernanceData::new((*self.our_key).clone());
                let (signers, quorum) = governance_data
                    .get_quorum_and_signers(
                        ProtocolTypes::Validation,
                        &SchemaType::Governance,
                        Namespace::new(),
                    )?;

                Ok((
                    ValidationReq::Create {
                        event_request: request.clone(),
                        gov_version: 0,
                        subject_id: self.subject_id.clone(),
                    },
                    quorum,
                    signers,
                    None,
                    CurrentRequestRoles {
                        evaluation: RoleDataRegister {
                            workers: HashSet::new(),
                            quorum: Quorum::default(),
                        },
                        compilation: RoleDataRegister {
                            workers: HashSet::new(),
                            quorum: Quorum::default(),
                        },
                        approval: RoleDataRegister {
                            workers: HashSet::new(),
                            quorum: Quorum::default(),
                        },
                    },
                    SchemaType::Governance,
                    None,
                ))
            } else {
                let (signers, quorum) = get_quorum_and_signers(
                    ctx,
                    &create.governance_id,
                    ProtocolTypes::Validation,
                    create.schema_id.clone(),
                    create.namespace.clone(),
                )
                .await?;

                let init_state = get_init_state(
                    ctx,
                    &create.governance_id,
                    create.schema_id.clone(),
                )
                .await?;

                let gov_version =
                    get_version(ctx, &create.governance_id).await?;

                Ok((
                    ValidationReq::Create {
                        event_request: request.clone(),
                        gov_version,
                        subject_id: self.subject_id.clone(),
                    },
                    quorum,
                    signers,
                    init_state,
                    CurrentRequestRoles {
                        evaluation: RoleDataRegister {
                            workers: HashSet::new(),
                            quorum: Quorum::default(),
                        },
                        compilation: RoleDataRegister {
                            workers: HashSet::new(),
                            quorum: Quorum::default(),
                        },
                        approval: RoleDataRegister {
                            workers: HashSet::new(),
                            quorum: Quorum::default(),
                        },
                    },
                    create.schema_id.clone(),
                    None,
                ))
            }
        } else {
            let Some((hash, ..)) = self.helpers else {
                return Err(RequestManagerError::HelpersNotInitialized);
            };

            let governance_data = self.get_governance_data(ctx).await?;

            let has_compilation = compile.is_some();

            let (actual_protocols, gov_version, sn) = match (
                compile,
                eval,
                appro_data.clone(),
            ) {
                (
                    Some((_, compile_data)),
                    Some((eval_req, eval_data)),
                    Some(approval_data),
                ) => (
                    ActualProtocols::CompileEvalApprove {
                        compile_data,
                        eval_data,
                        approval_data: Box::new(approval_data),
                    },
                    eval_req.gov_version,
                    Some(eval_req.sn),
                ),
                (
                    Some((_, compile_data)),
                    Some((eval_req, eval_data)),
                    None,
                ) => (
                    ActualProtocols::CompileEval {
                        compile_data,
                        eval_data,
                    },
                    eval_req.gov_version,
                    Some(eval_req.sn),
                ),
                (Some((compile_req, compile_data)), None, None) => (
                    ActualProtocols::Compile { compile_data },
                    compile_req.gov_version,
                    Some(compile_req.sn),
                ),
                (None, Some((eval_req, eval_data)), Some(approval_data)) => (
                    ActualProtocols::EvalApprove {
                        eval_data,
                        approval_data: Box::new(approval_data),
                    },
                    eval_req.gov_version,
                    Some(eval_req.sn),
                ),
                (None, Some((eval_req, eval_data)), None) => (
                    ActualProtocols::Eval { eval_data },
                    eval_req.gov_version,
                    Some(eval_req.sn),
                ),
                (None, None, _) => {
                    (ActualProtocols::None, governance_data.version, None)
                }
                (Some(_), None, Some(_)) => {
                    return Err(RequestManagerError::InvalidRequestState {
                        expected: "compilation with evaluation before approval",
                        got: "compilation with approval but without evaluation",
                    });
                }
            };

            let lease = acquire_subject(
                ctx,
                &self.subject_id,
                self.requester_id(),
                None,
                self.needs_subject_manager(),
            )
            .await?;
            let metadata = get_metadata(ctx, &self.subject_id).await;
            let last_ledger_event = match metadata {
                Ok(metadata) => {
                    let last_ledger_event =
                        get_last_ledger_event(ctx, &self.subject_id).await;
                    lease.finish(ctx).await?;
                    (metadata, last_ledger_event?)
                }
                Err(error) => {
                    lease.finish(ctx).await?;
                    return Err(error.into());
                }
            };

            let (metadata, last_ledger_event) = last_ledger_event;

            if gov_version != governance_data.version {
                return Err(RequestManagerError::GovernanceVersionChanged {
                    governance_id: metadata.governance_id,
                    expected: gov_version,
                    current: governance_data.version,
                });
            }

            let sn = if let Some(sn) = sn {
                sn
            } else {
                metadata.sn + 1
            };

            let (signers, quorum) = governance_data.get_quorum_and_signers(
                ProtocolTypes::Validation,
                &metadata.schema_id,
                metadata.namespace.clone(),
            )?;

            let Some(last_ledger_event) = last_ledger_event else {
                return Err(RequestManagerError::LastLedgerEventNotFound);
            };

            let ledger_hash = last_ledger_event.ledger_hash(hash)?;
            let schema_id = metadata.schema_id.clone();

            // A version mismatch returned above, so the versions are
            // equal here: the roles below always resolve.
            let current_request_roles = {
                let (evaluation_workers, evaluation_quorum) = governance_data
                    .get_quorum_and_signers(
                    ProtocolTypes::Evaluation,
                    &metadata.schema_id,
                    metadata.namespace.clone(),
                )?;

                let (compilation_workers, compilation_quorum) =
                    if has_compilation {
                        governance_data.get_quorum_and_signers(
                            ProtocolTypes::Compilation,
                            &SchemaType::Governance,
                            Namespace::new(),
                        )?
                    } else {
                        (HashSet::new(), Quorum::default())
                    };

                let (approval_workers, approval_quorum) =
                    if appro_data.is_some() {
                        governance_data.get_quorum_and_signers(
                            ProtocolTypes::Approval,
                            &SchemaType::Governance,
                            Namespace::new(),
                        )?
                    } else {
                        (HashSet::new(), Quorum::default())
                    };

                CurrentRequestRoles {
                    evaluation: RoleDataRegister {
                        workers: evaluation_workers,
                        quorum: evaluation_quorum,
                    },
                    compilation: RoleDataRegister {
                        workers: compilation_workers,
                        quorum: compilation_quorum,
                    },
                    approval: RoleDataRegister {
                        workers: approval_workers,
                        quorum: approval_quorum,
                    },
                }
            };

            Ok((
                ValidationReq::Event {
                    actual_protocols: Box::new(actual_protocols),
                    event_request: request.clone(),
                    metadata: Box::new(metadata),
                    last_data: Box::new(LastData {
                        vali_data: last_ledger_event
                            .protocols
                            .get_validation_data(),
                        gov_version: last_ledger_event.gov_version,
                        approval_data_hash: last_ledger_event
                            .protocols
                            .approval_data_hash(&hash)?,
                    }),
                    gov_version,
                    ledger_hash,
                    sn,
                },
                quorum,
                signers,
                None,
                current_request_roles,
                schema_id,
                Some(governance_data),
            ))
        }
    }

    async fn run_approval(
        &mut self,
        ctx: &mut ActorContext<Self>,
        signed_approval_req: Signed<ApprovalReq>,
        approvers: RoleDataRegister,
        signers: HashSet<PublicKey>,
        quorum: Quorum,
    ) -> Result<(), RequestManagerError> {
        let Some((hash, network)) = self.helpers.clone() else {
            return Err(RequestManagerError::HelpersNotInitialized);
        };

        self.start_phase_metrics(crate::watchdog::PHASE_APPROVAL);
        self.arm_watchdog(
            ctx,
            crate::watchdog::PHASE_APPROVAL,
            crate::watchdog::budget_for_approval(
                signed_approval_req.content().deadline,
                ave_common::identity::TimeStamp::now(),
            ),
        )?;
        debug!(
            msg_type = "PhaseStart",
            phase = "approval",
            request_id = %self.id,
            "Init approval"
        );
        let child = ctx
            .create_child(
                "approval",
                Approval::new(
                    self.our_key.clone(),
                    signed_approval_req,
                    approvers,
                    quorum,
                    hash,
                    network,
                ),
            )
            .await?;

        child
            .tell(ApprovalMessage::Create {
                request_id: self.id.clone(),
                version: self.version,
                signers,
            })
            .await?;

        send_to_tracking(
            ctx,
            RequestTrackingMessage::UpdateState {
                request_id: self.id.clone(),
                state: RequestState::Approval,
            },
        )
        .await?;

        Ok(())
    }

    async fn run_validation(
        &mut self,
        ctx: &mut ActorContext<Self>,
        request: Signed<ValidationReq>,
        quorum: Quorum,
        signers: HashSet<PublicKey>,
        init_state: Option<ValueWrapper>,
        current_request_roles: CurrentRequestRoles,
    ) -> Result<(), RequestManagerError> {
        let Some((hash, network)) = self.helpers.clone() else {
            return Err(RequestManagerError::HelpersNotInitialized);
        };

        self.start_phase_metrics(crate::watchdog::PHASE_VALIDATION);
        self.arm_watchdog(
            ctx,
            crate::watchdog::PHASE_VALIDATION,
            crate::watchdog::budget_for_validation(signers.len() as u32),
        )?;
        debug!(
            msg_type = "PhaseStart",
            phase = "validation",
            request_id = %self.id,
            "Init validation"
        );
        let child = ctx
            .create_child(
                "validation",
                Validation::new(
                    self.our_key.clone(),
                    request,
                    init_state,
                    current_request_roles,
                    quorum,
                    hash,
                    network,
                ),
            )
            .await?;

        child
            .tell(ValidationMessage::Create {
                request_id: self.id.clone(),
                version: self.version,
                signers,
            })
            .await?;

        send_to_tracking(
            ctx,
            RequestTrackingMessage::UpdateState {
                request_id: self.id.clone(),
                state: RequestState::Validation,
            },
        )
        .await?;

        Ok(())
    }
    //////// Distribution
    ////////////////////////////////////////////////
    async fn build_ledger(
        &mut self,
        ctx: &mut ActorContext<Self>,
        val_req: ValidationReq,
        val_res: ValidationData,
        approval_data: Option<ApprovalData>,
        distribution_plan: Vec<DistributionPlanEntry>,
    ) -> Result<Ledger, RequestManagerError> {
        let Some((hash, ..)) = self.helpers else {
            return Err(RequestManagerError::HelpersNotInitialized);
        };

        let (protocols, ledger_seal) = match val_req {
            ValidationReq::Create {
                event_request,
                gov_version,
                ..
            } => {
                let protocols = Protocols::Create {
                    event_request,
                    validation: val_res,
                };

                let protocols_hash = protocols.hash_for_ledger(&hash)?;

                let ledger_seal = LedgerSeal {
                    gov_version,
                    sn: 0,
                    prev_ledger_event_hash: DigestIdentifier::default(),
                    protocols_hash,
                };

                (protocols, ledger_seal)
            }
            ValidationReq::Event {
                actual_protocols,
                event_request,
                ledger_hash,
                metadata,
                gov_version,
                sn,
                ..
            } => {
                let protocols = Protocols::build(
                    metadata.schema_id.is_gov(),
                    event_request,
                    *actual_protocols,
                    approval_data,
                    val_res,
                )?;

                let protocols_hash = protocols.hash_for_ledger(&hash)?;

                let ledger_seal = LedgerSeal {
                    gov_version,
                    sn,
                    prev_ledger_event_hash: ledger_hash,
                    protocols_hash,
                };

                (protocols, ledger_seal)
            }
        };

        let signature =
            get_sign(ctx, SignTypesNode::LedgerSeal(ledger_seal.clone()))
                .await?;

        let ledger = Ledger {
            gov_version: ledger_seal.gov_version,
            sn: ledger_seal.sn,
            prev_ledger_event_hash: ledger_seal.prev_ledger_event_hash,
            ledger_seal_signature: signature,
            protocols,
        };

        self.on_event(
            RequestManagerEvent::UpdateState {
                state: Box::new(RequestManagerState::UpdateSubject {
                    ledger: ledger.clone(),
                    distribution_plan: distribution_plan.clone(),
                }),
            },
            ctx,
        )
        .await;

        Ok(ledger)
    }

    async fn update_subject(
        &mut self,
        ctx: &mut ActorContext<Self>,
        ledger: Ledger,
        distribution_plan: Vec<DistributionPlanEntry>,
    ) -> Result<(), RequestManagerError> {
        // Defense in depth: a new event that even fragments could
        // not carry is rejected before commit instead of persisting
        // an unreplicable ledger. Reassembly-bound, not wire-bound:
        // anything below it still replicates (fragmented past the
        // wire cap), so already-persisted larger ledgers are a
        // replication concern, never a commit error.
        if borsh::to_vec(&ledger).map(|bytes| bytes.len()).unwrap_or(0)
            > crate::distribution::worker::DistriWorker::MAX_FRAGMENT_EVENT_BYTES
        {
            return Err(RequestManagerError::ActorError(
                ActorError::Functional {
                    description: format!(
                        "New event exceeds the replicable size bound ({} bytes)",
                        crate::distribution::worker::DistriWorker::MAX_FRAGMENT_EVENT_BYTES
                    ),
                },
            ));
        }
        if ledger.get_event_request_type().is_create_event() {
            if let Err(e) = create_subject(ctx, ledger.clone()).await {
                // Only the creations quota maps to `CheckLimit`;
                // any other deterministic rejection carries its own
                // reason instead of a misleading limit message.
                if let ActorError::Functional { description } = &e
                    && description.contains("Maximum number of subjects")
                {
                    return Err(RequestManagerError::CheckLimit);
                }
                if let ActorError::Functional { description } = e {
                    return Err(RequestManagerError::CreateRejected {
                        details: description,
                    });
                }
                return Err(e.into());
            }
        } else {
            let lease = acquire_subject(
                ctx,
                &self.subject_id,
                self.requester_id(),
                None,
                self.needs_subject_manager(),
            )
            .await?;
            let update_result = update_ledger(
                ctx,
                &self.subject_id,
                vec![ledger.clone()],
                false,
            )
            .await;
            lease.finish(ctx).await?;
            update_result?;
        }

        self.on_event(
            RequestManagerEvent::UpdateState {
                state: Box::new(RequestManagerState::Distribution {
                    ledger,
                    distribution_plan,
                }),
            },
            ctx,
        )
        .await;

        Ok(())
    }

    async fn build_distribution(
        &mut self,
        ctx: &mut ActorContext<Self>,
        ledger: Ledger,
        mut distribution_plan: Vec<DistributionPlanEntry>,
    ) -> Result<bool, RequestManagerError> {
        let is_governance = match ledger.get_event_request() {
            Some(EventRequest::Create(create)) => create.schema_id.is_gov(),
            Some(_) => self.governance_id.is_none(),
            None => false,
        };

        if is_governance {
            let governance_id = ledger.get_subject_id();
            distribution_plan =
                get_witnesses(ctx, &governance_id, WitnessesData::Gov)
                    .await?
                    .into_iter()
                    .map(|node| DistributionPlanEntry {
                        node,
                        mode: DistributionPlanMode::Clear,
                    })
                    .collect();
        }

        distribution_plan.retain(|entry| entry.node != *self.our_key);

        if distribution_plan.is_empty() {
            debug!(
                request_id = %self.id,
                "No witnesses available for distribution"
            );
            return Ok(false);
        }

        self.run_distribution(ctx, distribution_plan, ledger)
            .await?;

        Ok(true)
    }

    async fn run_distribution(
        &mut self,
        ctx: &mut ActorContext<Self>,
        distribution_plan: Vec<DistributionPlanEntry>,
        ledger: Ledger,
    ) -> Result<(), RequestManagerError> {
        let Some((.., network)) = self.helpers.clone() else {
            return Err(RequestManagerError::HelpersNotInitialized);
        };

        self.start_phase_metrics("distribution");
        debug!(
            msg_type = "PhaseStart",
            phase = "distribution",
            request_id = %self.id,
            "Init distribution"
        );
        let child = ctx
            .create_child(
                "distribution",
                Distribution::new(
                    network,
                    DistributionType::Request,
                    self.id.clone(),
                ),
            )
            .await?;

        child
            .tell(DistributionMessage::Create {
                ledger: Box::new(ledger),
                distribution_plan,
            })
            .await?;

        send_to_tracking(
            ctx,
            RequestTrackingMessage::UpdateState {
                request_id: self.id.clone(),
                state: RequestState::Distribution,
            },
        )
        .await?;

        Ok(())
    }

    //////// Reboot
    ////////////////////////////////////////////////
    async fn init_wait(
        &self,
        ctx: &mut ActorContext<Self>,
        governance_id: &DigestIdentifier,
    ) -> Result<(), RequestManagerError> {
        let Some(config): Option<ConfigHelper> =
            ctx.system().get_helper("config")
        else {
            return Err(RequestManagerError::ActorError(ActorError::Helper {
                name: "config".to_owned(),
                reason: "Not found".to_owned(),
            }));
        };
        let actor = ctx
            .create_child(
                "reboot",
                Reboot::new(
                    governance_id.clone(),
                    self.id.clone(),
                    config.sync_reboot.stability_check_interval_secs,
                    config.sync_reboot.stability_check_max_retries,
                ),
            )
            .await?;

        actor.tell(RebootMessage::Init).await?;

        Ok(())
    }

    /// Test-only record of a direct single-witness Request origin,
    /// taken inside the `witnesses.len() == 1` branch of `init_update`
    /// before the pull is sent. Production logic is untouched.
    #[cfg(feature = "test")]
    fn note_direct_request_origin(
        ctx: &ActorContext<Self>,
        request_id: &DigestIdentifier,
        governance_id: &DigestIdentifier,
        witness: &PublicKey,
    ) {
        if let Some(faults) = ctx
            .system()
            .get_helper::<crate::helpers::network::test_faults::SharedFaultRegistry>(
                "test_faults",
            )
            && let Ok(mut faults) = faults.lock()
        {
            faults.note_direct_request_origin(
                request_id.to_string(),
                governance_id.to_string(),
                witness.to_string(),
                "DirectRequest".to_owned(),
            );
        }
    }

    async fn init_update(
        &self,
        ctx: &mut ActorContext<Self>,
        governance_id: &DigestIdentifier,
    ) -> Result<(), RequestManagerError> {
        let Some((.., network)) = self.helpers.clone() else {
            return Err(RequestManagerError::HelpersNotInitialized);
        };

        let gov_sn = get_gov_sn(ctx, governance_id).await?;

        let mut witnesses = {
            let gov_witnesses =
                get_witnesses(ctx, governance_id, WitnessesData::Gov).await?;

            let auth_witnesses =
                Self::get_sync_peers(ctx, governance_id.clone())
                    .await
                    .unwrap_or_default();

            gov_witnesses
                .union(&auth_witnesses)
                .cloned()
                .collect::<HashSet<PublicKey>>()
        };

        witnesses.remove(&self.our_key);

        if witnesses.is_empty() {
            if let Ok(actor) = ctx.reference().await {
                actor
                    .tell(RequestManagerMessage::FinishReboot {
                        request_id: self.id.clone(),
                    })
                    .await?;
            } else {
                warn!(
                    request_id = %self.id,
                    "Dropping FinishReboot: manager reference unavailable"
                );
            }
        } else if witnesses.len() == 1 {
            let Some(objective) = witnesses.iter().next() else {
                error!(
                    request_id = %self.id,
                    governance_id = %governance_id,
                    "Witness set became empty while selecting single reboot target"
                );
                return Err(RequestManagerError::ActorError(
                    ActorError::FunctionalCritical {
                        description:
                            "Witness set became empty while selecting single reboot target"
                                .to_owned(),
                    },
                ));
            };
            let info = ComunicateInfo {
                receiver: objective.clone(),
                request_id: String::default(),
                version: 0,
                receiver_actor: format!(
                    "/user/node/distributor_{}",
                    governance_id
                ),
            };
            #[cfg(feature = "test")]
            Self::note_direct_request_origin(
                ctx,
                &self.id,
                governance_id,
                objective,
            );

            let message = ActorMessage::DistributionLedgerReq {
                actual_sn: Some(gov_sn),
                target_sn: None,
                subject_id: governance_id.clone(),
                already_verified_transfer_sn: None,
                expected_governance_id: Some(governance_id.clone()),
            };
            network
                .send_command(ave_network::CommandHelper::SendMessage {
                    delivery: delivery_of(&message),
                    message: NetworkMessage::new(info, message),
                })
                .await?;

            let Ok(actor) = ctx.reference().await else {
                warn!(
                    request_id = %self.id,
                    "Dropping RebootWait: manager reference unavailable"
                );
                return Ok(());
            };

            actor
                .tell(RequestManagerMessage::RebootWait {
                    request_id: self.id.clone(),
                    governance_id: governance_id.clone(),
                })
                .await?;
        } else {
            let Some(config): Option<ConfigHelper> =
                ctx.system().get_helper("config")
            else {
                return Err(RequestManagerError::HelpersNotInitialized);
            };
            let data = UpdateNew {
                network,
                subject_id: governance_id.clone(),
                our_sn: Some(gov_sn),
                witnesses: witnesses.clone(),
                update_type: UpdateType::Request {
                    subject_id: self.subject_id.clone(),
                    id: self.id.clone(),
                },
                subject_kind_hint: Some(
                    crate::update::UpdateSubjectKind::Governance,
                ),
                round_retry_interval_secs: config
                    .sync_update
                    .round_retry_interval_secs,
                max_round_retries: config.sync_update.max_round_retries,
                witness_retry_count: config.sync_update.witness_retry_count,
                witness_retry_interval_secs: config
                    .sync_update
                    .witness_retry_interval_secs,
            };

            let updater = Update::new(data);
            let Ok(child) = ctx.create_child("update", updater).await else {
                let Ok(actor) = ctx.reference().await else {
                    warn!(
                        request_id = %self.id,
                        "Dropping RebootWait after update-spawn failure: manager reference unavailable"
                    );
                    return Ok(());
                };

                actor
                    .tell(RequestManagerMessage::RebootWait {
                        request_id: self.id.clone(),
                        governance_id: governance_id.clone(),
                    })
                    .await?;

                return Ok(());
            };

            child
                .tell(UpdateMessage::Run {
                    witnesses,
                    our_sn: Some(gov_sn),
                    subject_kind_hint: Some(
                        crate::update::UpdateSubjectKind::Governance,
                    ),
                })
                .await?;
        }

        Ok(())
    }

    async fn get_sync_peers(
        ctx: &ActorContext<Self>,
        governance_id: DigestIdentifier,
    ) -> Result<HashSet<PublicKey>, RequestManagerError> {
        let path = ActorPath::from("/user/node/auth");
        let actor = ctx.system().get_actor::<SubjectAccess>(&path).await?;

        let response = actor
            .ask(SubjectAccessMessage::GetSyncPeers {
                subject_id: governance_id,
            })
            .await?;

        match response {
            SubjectAccessResponse::Peers(peers) => Ok(peers),
            _ => Err(RequestManagerError::ActorError(
                ActorError::UnexpectedResponse {
                    path,
                    expected: "SubjectAccessResponse::Peers".to_owned(),
                },
            )),
        }
    }

    //////// General
    ////////////////////////////////////////////////
    async fn send_reboot(
        &self,
        ctx: &ActorContext<Self>,
        governance_id: DigestIdentifier,
    ) -> Result<(), ActorError> {
        let Ok(actor) = ctx.reference().await else {
            warn!(
                request_id = %self.id,
                "Dropping reboot: manager reference unavailable"
            );
            return Ok(());
        };

        actor
            .tell(RequestManagerMessage::Reboot {
                request_id: self.id.clone(),
                governance_id,
                reboot_type: RebootType::TimeOut,
            })
            .await
    }

    async fn match_error(
        &mut self,
        ctx: &mut ActorContext<Self>,
        error: RequestManagerError,
    ) {
        match error {
            RequestManagerError::NoEvaluatorsAvailable {
                governance_id,
                ..
            }
            | RequestManagerError::NoApproversAvailable {
                governance_id, ..
            }
            | RequestManagerError::NoCompilersAvailable {
                governance_id, ..
            }
            | RequestManagerError::NoValidatorsAvailable {
                governance_id,
                ..
            }
            | RequestManagerError::GovernanceVersionChanged {
                governance_id,
                ..
            } => {
                if let Err(e) = self.send_reboot(ctx, governance_id).await {
                    crash_system(ctx, e).await;
                }
            }
            RequestManagerError::CheckLimit
            | RequestManagerError::CreateRejected { .. }
            | RequestManagerError::Governance(..)
            | RequestManagerError::NotIssuer
            | RequestManagerError::NotCreator => {
                if let Err(e) = self
                    .abort_request(
                        ctx,
                        error.to_string(),
                        None,
                        (*self.our_key).clone(),
                    )
                    .await
                {
                    crash_system(
                        ctx,
                        ActorError::FunctionalCritical {
                            description: e.to_string(),
                        },
                    )
                    .await;
                }
            }
            _ => {
                crash_system(
                    ctx,
                    ActorError::FunctionalCritical {
                        description: error.to_string(),
                    },
                )
                .await;
            }
        }
    }

    async fn finish_request(
        &mut self,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), RequestManagerError> {
        self.finish_request_metrics("finished");
        info!(
            msg_type = "RequestFinish",
            request_id = %self.id,
            "Ending {}",
            self.id
        );
        send_to_tracking(
            ctx,
            RequestTrackingMessage::UpdateState {
                request_id: self.id.clone(),
                state: RequestState::Finish,
            },
        )
        .await?;

        self.on_event(RequestManagerEvent::Finish, ctx).await;

        // Tracker managers leave at most two checkpoint events per
        // request behind; the manager outlives the request, so wipe
        // them instead of accumulating history forever. A later purge
        // would collect a failed wipe, and recovery never needs a
        // finished request.
        if !self.durable
            && let Err(e) = purge_storage(ctx).await
        {
            warn!(
                request_id = %self.id,
                error = %e,
                "Failed to purge ephemeral request storage"
            );
        }

        self.end_request(ctx).await?;

        Ok(())
    }

    async fn reboot(
        &mut self,
        ctx: &mut ActorContext<Self>,
        reboot_type: RebootType,
        governance_id: DigestIdentifier,
    ) -> Result<(), RequestManagerError> {
        let Some(config): Option<ConfigHelper> =
            ctx.system().get_helper("config")
        else {
            return Err(ActorError::Helper {
                name: "config".to_owned(),
                reason: "Not found".to_owned(),
            }
            .into());
        };
        self.start_phase_metrics("reboot");
        self.on_event(
            RequestManagerEvent::UpdateState {
                state: Box::new(RequestManagerState::Reboot),
            },
            ctx,
        )
        .await;

        match reboot_type {
            RebootType::Normal => {
                debug!(
                    msg_type = "Reboot",
                    kind = "normal",
                    request_id = %self.id,
                    "Launching Normal reboot"
                );
                send_to_tracking(
                    ctx,
                    RequestTrackingMessage::UpdateState {
                        request_id: self.id.clone(),
                        state: RequestState::Reboot,
                    },
                )
                .await?;

                let actor = ctx.reference().await?;
                actor
                    .tell(RequestManagerMessage::RebootUpdate {
                        request_id: self.id.clone(),
                        governance_id: governance_id.clone(),
                    })
                    .await?;
            }
            RebootType::Diff => {
                debug!(
                    msg_type = "Reboot",
                    kind = "diff",
                    request_id = %self.id,
                    "Launching Diff reboot"
                );
                self.retry_diff += 1;

                let seconds = Self::retry_seconds_for_attempt(
                    &config.sync_reboot.diff_retry_schedule_secs,
                    self.retry_diff,
                );

                debug!(
                    msg_type = "RebootRetry",
                    request_id = %self.id,
                    try = self.retry_diff,
                    seconds = seconds,
                    "Launching Diff reboot retry"
                );

                send_to_tracking(
                    ctx,
                    RequestTrackingMessage::UpdateState {
                        request_id: self.id.clone(),
                        state: RequestState::RebootDiff {
                            seconds,
                            count: self.retry_diff,
                        },
                    },
                )
                .await?;

                ctx.schedule_once(
                    Duration::from_secs(seconds),
                    RequestManagerMessage::RebootUpdate {
                        request_id: self.id.clone(),
                        governance_id: governance_id.clone(),
                    },
                )?;
            }
            RebootType::TimeOut => {
                self.retry_timeout += 1;

                let seconds = Self::retry_seconds_for_attempt(
                    &config.sync_reboot.timeout_retry_schedule_secs,
                    self.retry_timeout,
                );

                info!(
                    msg_type = "RebootTimeout",
                    request_id = %self.id,
                    try = self.retry_timeout,
                    seconds = seconds,
                    "Launching TimeOut reboot"
                );
                send_to_tracking(
                    ctx,
                    RequestTrackingMessage::UpdateState {
                        request_id: self.id.clone(),
                        state: RequestState::RebootTimeOut {
                            seconds,
                            count: self.retry_timeout,
                        },
                    },
                )
                .await?;

                ctx.schedule_once(
                    Duration::from_secs(seconds),
                    RequestManagerMessage::RebootUpdate {
                        request_id: self.id.clone(),
                        governance_id: governance_id.clone(),
                    },
                )?;
            }
        }

        Ok(())
    }

    /// The compilation phase only runs for governance facts that add a
    /// schema, change a contract (or its initial value), or switch the
    /// toolchain pin while schemas exist (recompile-all under the new
    /// pin).
    async fn gov_fact_needs_compilation(
        &self,
        ctx: &mut ActorContext<Self>,
    ) -> bool {
        if self.governance_id.is_some() {
            return false;
        }

        let Some(request) = &self.request else {
            return false;
        };

        let EventRequest::Fact(fact_request) = request.content() else {
            return false;
        };

        // The committed state decides recompile-all; on lookup failure
        // fall back to the payload-only set (no new failure mode).
        let pre = get_metadata(ctx, &self.subject_id).await.ok().and_then(
            |metadata| {
                crate::governance::data::GovernanceData::try_from(
                    metadata.properties,
                )
                .ok()
            },
        );
        pre.map_or_else(
            || {
                schemas_to_compile(&fact_request.payload)
                    .is_some_and(|schemas| !schemas.is_empty())
            },
            |pre_data| {
                needs_compilation_evidence(&fact_request.payload, &pre_data)
            },
        )
    }

    /// Sweeps the staged contract artifacts of an aborted governance
    /// fact: the request will never commit, so its pre-commit
    /// compilation output would linger on disk otherwise. Best-effort:
    /// failures are logged, never propagated — the abort must complete,
    /// and a leftover stage is consumed or discarded by the next commit
    /// touching the same contract.
    async fn sweep_staged_contracts(&self, ctx: &mut ActorContext<Self>) {
        if !self.gov_fact_needs_compilation(ctx).await {
            return;
        }

        let Some(request) = &self.request else {
            return;
        };
        let EventRequest::Fact(fact_request) = request.content() else {
            return;
        };
        let mut sources = payload_contract_sources(&fact_request.payload);
        // Pin-switch recompiles stage committed sources that the
        // payload never lists: on abort their staging must be swept
        // too, or it lingers until the boot sweep. The official
        // artifact is never touched either way — only staging dies.
        if serde_json::from_value::<GovernanceEvent>(
            fact_request.payload.0.clone(),
        )
        .ok()
        .and_then(|event| event.toolchain)
        .is_some()
            && let Ok(metadata) = get_metadata(ctx, &self.subject_id).await
            && let Ok(committed) = GovernanceData::try_from(metadata.properties)
        {
            sources.extend(
                committed
                    .schemas
                    .iter()
                    .map(|(id, schema)| (id.clone(), schema.contract.clone())),
            );
        }
        if sources.is_empty() {
            return;
        }

        let Some((hash, ..)) = self.helpers.clone() else {
            return;
        };
        let Some(config) = ctx.system().get_helper::<ConfigHelper>("config")
        else {
            return;
        };

        let register_path = ActorPath::from(format!(
            "/user/node/subject_manager/{}/contract_register",
            self.subject_id
        ));
        let register = ctx
            .system()
            .get_actor::<ContractRegister>(&register_path)
            .await
            .ok();

        for (schema_id, source) in sources {
            let contract_hash = match hash_borsh(&*hash.hasher(), &source) {
                Ok(contract_hash) => contract_hash,
                Err(error) => {
                    warn!(
                        request_id = %self.id,
                        error = %error,
                        "Can not hash staged contract source during \
                         abort sweep"
                    );
                    continue;
                }
            };
            let staging_name = format!(
                "{}_temp_staging_{}_{}",
                self.subject_id, schema_id, contract_hash
            );

            if let Some(register) = &register
                && let Err(error) = register
                    .tell(ContractRegisterMessage::DeleteMetadata {
                        contract_name: staging_name.clone(),
                    })
                    .await
            {
                warn!(
                    request_id = %self.id,
                    contract_name = %staging_name,
                    error = %error,
                    "Can not drop staged contract metadata during \
                     abort sweep"
                );
            }

            // Fail closed: never delete outside the contracts root;
            // a hostile name only leaks its own staging dir.
            let Some(staging_path) = crate::compilation::join_contained(
                &config.contracts_path,
                &staging_name,
            ) else {
                warn!(
                    request_id = %self.id,
                    contract_name = %staging_name,
                    "Refusing to sweep staging path outside contracts root"
                );
                continue;
            };
            match fs::remove_dir_all(staging_path).await {
                Ok(()) => {
                    debug!(
                        request_id = %self.id,
                        contract_name = %staging_name,
                        "Swept staged contract artifact of aborted request"
                    );
                }
                // Never staged locally: nothing to sweep.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    warn!(
                        request_id = %self.id,
                        contract_name = %staging_name,
                        error = %error,
                        "Can not remove staged contract artifact during \
                         abort sweep"
                    );
                }
            }
        }
    }

    async fn match_command(
        &mut self,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), RequestManagerError> {
        match self.command {
            ReqManInitMessage::Evaluate => {
                if self.gov_fact_needs_compilation(ctx).await {
                    self.build_compilation(ctx).await
                } else {
                    self.build_evaluation(ctx, None).await
                }
            }
            ReqManInitMessage::Validate => {
                let (
                    request,
                    quorum,
                    signers,
                    init_state,
                    current_request_roles,
                ) = self.build_validation_req(ctx, None, None, None).await?;

                self.run_validation(
                    ctx,
                    request,
                    quorum,
                    signers,
                    init_state,
                    current_request_roles,
                )
                .await
            }
        }
    }

    async fn check_request_roles_after_reboot(
        &self,
        ctx: &ActorContext<Self>,
    ) -> Result<(), RequestManagerError> {
        let Some(request) = self.request.clone() else {
            return Err(RequestManagerError::RequestNotSet);
        };

        let governance_id =
            self.governance_id.as_ref().unwrap_or(&self.subject_id);
        let subject_data = match request.content() {
            EventRequest::Create(..) => None,
            _ => get_subject_data(ctx, &self.subject_id).await?,
        };

        let creator_scope =
            match request.content() {
                EventRequest::Create(create) if !create.schema_id.is_gov() => {
                    Some((create.schema_id.clone(), create.namespace.clone()))
                }
                _ => subject_data.as_ref().and_then(|subject_data| {
                    match subject_data {
                        SubjectData::Tracker {
                            schema_id,
                            namespace,
                            ..
                        } => Some((
                            schema_id.clone(),
                            Namespace::from(namespace.clone()),
                        )),
                        _ => None,
                    }
                }),
            };

        if let Some((schema_id, namespace)) = creator_scope
            && !has_role(
                ctx,
                governance_id,
                HashThisRole::Schema {
                    who: (*self.our_key).clone(),
                    role: RoleTypes::Creator,
                    schema_id,
                    namespace,
                },
            )
            .await?
        {
            return Err(RequestManagerError::NotCreator);
        }

        if let EventRequest::Fact { .. } = request.content() {
            let Some(subject_data) = subject_data else {
                return Err(RequestManagerError::SubjecData);
            };

            match subject_data {
                SubjectData::Tracker {
                    schema_id,
                    namespace,
                    ..
                } => {
                    if !has_role(
                        ctx,
                        governance_id,
                        HashThisRole::Schema {
                            who: request.signature().signer.clone(),
                            role: RoleTypes::Issuer,
                            schema_id,
                            namespace: Namespace::from(namespace),
                        },
                    )
                    .await?
                    {
                        return Err(RequestManagerError::NotIssuer);
                    }
                }
                SubjectData::Governance { .. } => {
                    if !has_role(
                        ctx,
                        governance_id,
                        HashThisRole::Gov {
                            who: request.signature().signer.clone(),
                            role: RoleTypes::Issuer,
                        },
                    )
                    .await?
                    {
                        return Err(RequestManagerError::NotIssuer);
                    }
                }
            }
        }

        Ok(())
    }

    /// Best-effort stop of one phase child: a child that is already
    /// gone is the desired end state, not an error. Already-closed
    /// ones are skipped so the runtime does not log a
    /// stop-confirmation error for them.
    async fn stop_phase_child<T>(
        ctx: &ActorContext<Self>,
        request_id: &DigestIdentifier,
        name: &str,
    ) where
        T: Actor + Handler<T>,
    {
        if let Ok(actor) = ctx.get_child::<T>(name).await
            && !actor.is_closed()
            && let Err(e) = actor.ask_stop().await
        {
            debug!(
                request_id = %request_id,
                error = %e,
                "Phase child already gone while stopping"
            );
        }
    }

    async fn stop_children(
        &self,
        ctx: &ActorContext<Self>,
    ) -> Result<(), RequestManagerError> {
        match self.state {
            RequestManagerState::Reboot => {
                tokio::join!(
                    Self::stop_phase_child::<Update>(ctx, &self.id, "update"),
                    Self::stop_phase_child::<Reboot>(ctx, &self.id, "reboot"),
                );
            }
            RequestManagerState::Compilation => {
                Self::stop_phase_child::<Compilation>(
                    ctx,
                    &self.id,
                    "compilation",
                )
                .await;
            }
            RequestManagerState::Evaluation { .. } => {
                Self::stop_phase_child::<Evaluation>(
                    ctx,
                    &self.id,
                    "evaluation",
                )
                .await;
            }
            RequestManagerState::Approval { .. } => {
                Self::stop_phase_child::<Approval>(ctx, &self.id, "approval")
                    .await;
            }
            RequestManagerState::Validation { .. } => {
                Self::stop_phase_child::<Validation>(
                    ctx,
                    &self.id,
                    "validation",
                )
                .await;
            }
            RequestManagerState::Distribution { .. } => {
                Self::stop_phase_child::<Distribution>(
                    ctx,
                    &self.id,
                    "distribution",
                )
                .await;
            }
            _ => {}
        }

        Ok(())
    }

    async fn abort_request(
        &mut self,
        ctx: &mut ActorContext<Self>,
        error: String,
        sn: Option<u64>,
        who: PublicKey,
    ) -> Result<(), RequestManagerError> {
        self.stop_children(ctx).await?;

        // The approvers' pending state for this request is dropped when
        // an in-flight request with approval is aborted. An abort
        // that hits a reboot must drop it too: the reboot follows a
        // phase that never closed, so a local pending vote may
        // still be around. The reboot state does not carry the
        // validation request, but the call is local and a no-op without
        // a pending vote, and one request per subject is live at a time,
        // so any pending vote belongs to the aborted request.
        let drop_pending = match &self.state {
            RequestManagerState::Approval { .. } => true,
            RequestManagerState::Validation { request, .. } => matches!(
                request.content(),
                ValidationReq::Event { actual_protocols, .. }
                if actual_protocols.needs_approval()
            ),
            RequestManagerState::Reboot => true,
            _ => false,
        };
        if drop_pending
            && let Err(e) = make_obsolete(ctx, &self.subject_id).await
        {
            warn!(
                request_id = %self.id,
                error = %e,
                "Failed to mark approval obsolete on abort"
            );
        }

        // The request will never commit: sweep the staged contract
        // artifacts of its compilation phase, if any.
        self.sweep_staged_contracts(ctx).await;

        self.finish_request_metrics("aborted");
        info!(
            msg_type = "RequestAbort",
            request_id = %self.id,
            "Aborting {}",
            self.id
        );
        send_to_tracking(
            ctx,
            RequestTrackingMessage::UpdateState {
                request_id: self.id.clone(),
                state: RequestState::Abort {
                    subject_id: self.subject_id.to_string(),
                    error,
                    sn,
                    who: who.to_string(),
                },
            },
        )
        .await?;

        self.on_event(RequestManagerEvent::Finish, ctx).await;

        // Same store hygiene as the success path: aborted tracker
        // requests must not leave checkpoints behind either.
        if !self.durable
            && let Err(e) = purge_storage(ctx).await
        {
            warn!(
                request_id = %self.id,
                error = %e,
                "Failed to purge ephemeral request storage"
            );
        }

        self.end_request(ctx).await?;

        Ok(())
    }

    async fn end_request(
        &self,
        ctx: &ActorContext<Self>,
    ) -> Result<(), RequestManagerError> {
        let actor = ctx.get_parent::<RequestHandler>().await?;
        actor
            .tell(RequestHandlerMessage::EndHandling {
                subject_id: self.subject_id.clone(),
            })
            .await?;

        Ok(())
    }
}

#[derive(Debug, Clone)]
pub enum RequestManagerMessage {
    Run {
        request_id: DigestIdentifier,
    },
    FirstRun {
        command: ReqManInitMessage,
        request: Arc<Signed<EventRequest>>,
        request_id: DigestIdentifier,
    },
    Abort {
        request_id: DigestIdentifier,
        who: PublicKey,
        reason: String,
        sn: u64,
    },
    ManualAbort,
    PurgeStorage,
    /// Watchdog timer for the running phase (see `arm_watchdog`):
    /// stale generations die quietly; a live one with the phase
    /// still running records a system incident and reboots.
    WatchdogFire {
        generation: u64,
        phase: &'static str,
    },
    Reboot {
        request_id: DigestIdentifier,
        governance_id: DigestIdentifier,
        reboot_type: RebootType,
    },
    RebootUpdate {
        request_id: DigestIdentifier,
        governance_id: DigestIdentifier,
    },
    RebootWait {
        request_id: DigestIdentifier,
        governance_id: DigestIdentifier,
    },
    FinishReboot {
        request_id: DigestIdentifier,
    },
    EvaluationRes {
        request_id: DigestIdentifier,
        eval_req: Box<EvaluationReq>,
        eval_res: EvaluationData,
    },
    CompilationRes {
        request_id: DigestIdentifier,
        compile_req: Box<CompilationReq>,
        compile_res: CompilationData,
    },
    ValidationRes {
        request_id: DigestIdentifier,
        val_req: Box<ValidationReq>,
        val_res: ValidationData,
        /// Approval tally collected by the validators, present when the
        /// request required approval. Boxed to keep the message size
        /// close to the other variants.
        approval_data: Option<Box<ApprovalData>>,
    },
    /// The approval phase closed: the request leaves the approval state
    /// and enters validation with the closed approval evidence.
    ApprovalClosed {
        request_id: DigestIdentifier,
        approval_data: Box<ApprovalData>,
    },
    FinishRequest {
        request_id: DigestIdentifier,
    },
}

impl Message for RequestManagerMessage {}

#[derive(
    Debug, Clone, Serialize, Deserialize, BorshDeserialize, BorshSerialize,
)]
pub enum RequestManagerEvent {
    Finish,
    UpdateState {
        state: Box<RequestManagerState>,
    },
    UpdateVersion {
        version: u64,
    },
    SafeState {
        command: ReqManInitMessage,
        request: Arc<Signed<EventRequest>>,
    },
}

impl Event for RequestManagerEvent {}

#[async_trait]
impl Actor for RequestManager {
    type Event = RequestManagerEvent;
    type Message = RequestManagerMessage;
    type Response = ();
    type SinkEvent = ();
    type ChildError = ActorError;
    type ChildFault = ActorError;

    fn get_span(id: &str, parent_span: Option<Span>) -> tracing::Span {
        parent_span.map_or_else(
            || info_span!("RequestManager", id),
            |parent_span| info_span!(parent: parent_span, "RequestManager", id),
        )
    }

    async fn pre_start(
        &mut self,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), ActorError> {
        if let Err(e) =
            self.init_store("request_manager", None, false, ctx).await
        {
            error!(
                error = %e,
                subject_id = %self.subject_id,
                "Failed to initialize store"
            );
            return Err(e);
        }

        if self.governance_id.is_none()
            && let Some(request) = &self.request
            && let EventRequest::Create(create) = request.content()
            && !create.schema_id.is_gov()
        {
            self.governance_id = Some(create.governance_id.clone());
        }

        Ok(())
    }
}

#[async_trait]
impl Handler<Self> for RequestManager {
    // The async state machine inlines all sub-futures and exceeds the default
    // threshold; a proper fix would require boxing every large sub-future.
    async fn handle_message(
        &mut self,
        _: ActorPath,
        msg: RequestManagerMessage,
        ctx: &mut ave_actors::ActorContext<Self>,
    ) -> Result<(), ActorError> {
        match msg {
            RequestManagerMessage::RebootUpdate {
                governance_id,
                request_id,
            } => {
                if request_id == self.id {
                    debug!(
                        msg_type = "RebootUpdate",
                        request_id = %self.id,
                        governance_id = %governance_id,
                        "Initializing reboot update"
                    );

                    if let Err(e) = self.init_update(ctx, &governance_id).await
                    {
                        error!(
                            msg_type = "RebootUpdate",
                            request_id = %self.id,
                            governance_id = %governance_id,
                            error = %e,
                            "Failed to initialize reboot update"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    }
                }
            }
            RequestManagerMessage::RebootWait {
                governance_id,
                request_id,
            } => {
                if request_id == self.id {
                    debug!(
                        msg_type = "RebootWait",
                        request_id = %self.id,
                        governance_id = %governance_id,
                        "Initializing reboot wait"
                    );

                    if let Err(e) = self.init_wait(ctx, &governance_id).await {
                        error!(
                            msg_type = "RebootWait",
                            request_id = %self.id,
                            governance_id = %governance_id,
                            error = %e,
                            "Failed to initialize reboot wait"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    }
                }
            }
            RequestManagerMessage::Reboot {
                governance_id,
                request_id,
                reboot_type,
            } => {
                if request_id == self.id {
                    if matches!(self.state, RequestManagerState::Reboot) {
                        debug!(
                            msg_type = "Reboot",
                            request_id = %self.id,
                            governance_id = %governance_id,
                            reboot_type = ?reboot_type,
                            "Already in reboot state, ignoring"
                        );
                    } else {
                        debug!(
                            msg_type = "Reboot",
                            request_id = %self.id,
                            governance_id = %governance_id,
                            reboot_type = ?reboot_type,
                            "Initiating reboot"
                        );
                        if let Err(e) = self.stop_children(ctx).await {
                            error!(
                                msg_type = "Reboot",
                                request_id = %self.id,
                                governance_id = %governance_id,
                                error = %e,
                                "Failed to stop children"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        };
                        if let Err(e) = self
                            .reboot(ctx, reboot_type, governance_id.clone())
                            .await
                        {
                            error!(
                                msg_type = "Reboot",
                                request_id = %self.id,
                                governance_id = %governance_id,
                                error = %e,
                                "Failed to initiate reboot"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        }
                    }
                }
            }
            RequestManagerMessage::FinishReboot { request_id } => {
                if request_id == self.id {
                    // A duplicate or late reboot completion must not
                    // re-run the command mid-phase (child name
                    // collisions crash the manager).
                    if !matches!(self.state, RequestManagerState::Reboot) {
                        warn!(
                            msg_type = "FinishReboot",
                            request_id = %self.id,
                            state = %self.state,
                            "Stale reboot completion outside reboot state, ignoring"
                        );
                        return Ok(());
                    }
                    debug!(
                        msg_type = "FinishReboot",
                        request_id = %self.id,
                        version = self.version,
                        "Reboot completed, resuming request"
                    );
                    if let Err(e) = self.stop_children(ctx).await {
                        error!(
                            msg_type = "FinishReboot",
                            request_id = %self.id,
                            error = %e,
                            "Failed to stop children before resuming"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    }
                    self.on_event(
                        RequestManagerEvent::UpdateVersion {
                            version: self.version + 1,
                        },
                        ctx,
                    )
                    .await;

                    if let Err(e) = send_to_tracking(
                        ctx,
                        RequestTrackingMessage::UpdateVersion {
                            request_id: self.id.clone(),
                            version: self.version,
                        },
                    )
                    .await
                    {
                        error!(
                            msg_type = "FinishReboot",
                            request_id = %self.id,
                            version = self.version,
                            error = %e,
                            "Failed to send version update to tracking"
                        );
                        return Err(crash_system(ctx, e).await);
                    }

                    if let Err(e) =
                        self.check_request_roles_after_reboot(ctx).await
                    {
                        error!(
                            msg_type = "FinishReboot",
                            request_id = %self.id,
                            error = %e,
                            "Failed to check signatures after reboot"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    }

                    if let Err(e) = self.match_command(ctx).await {
                        error!(
                            msg_type = "FinishReboot",
                            request_id = %self.id,
                            error = %e,
                            "Failed to execute command after reboot"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    }
                }
            }
            RequestManagerMessage::Abort {
                request_id,
                who,
                reason,
                sn,
            } => {
                if request_id == self.id {
                    // Like `ManualAbort`: a late abort must not kill a
                    // request already past its phases (applied ledger
                    // events report through tracking, not abort).
                    match &self.state {
                        RequestManagerState::Reboot
                        | RequestManagerState::Starting
                        | RequestManagerState::Compilation
                        | RequestManagerState::Evaluation { .. }
                        | RequestManagerState::Approval { .. }
                        | RequestManagerState::Validation { .. } => {
                            warn!(
                                msg_type = "Abort",
                                state = %self.state,
                                request_id = %self.id,
                                who = %who,
                                reason = %reason,
                                sn = sn,
                                "Request abort received"
                            );
                            if let Err(e) = self
                                .abort_request(ctx, reason, Some(sn), who)
                                .await
                            {
                                error!(
                                    msg_type = "Abort",
                                    request_id = %self.id,
                                    error = %e,
                                    "Failed to abort request"
                                );
                                self.match_error(ctx, e).await;
                                return Ok(());
                            }
                        }
                        _ => {
                            debug!(
                                msg_type = "LateAbort",
                                request_id = %self.id,
                                state = ?self.state,
                                "Late abort ignored: request not abortable"
                            );
                        }
                    }
                }
            }
            RequestManagerMessage::ManualAbort => {
                match &self.state {
                    RequestManagerState::Reboot
                    | RequestManagerState::Starting
                    | RequestManagerState::Compilation
                    | RequestManagerState::Evaluation { .. }
                    | RequestManagerState::Approval { .. }
                    | RequestManagerState::Validation { .. } => {
                        if let Err(e) = self
                            .abort_request(
                                ctx,
                                MANUAL_ABORT_ERROR.to_owned(),
                                None,
                                (*self.our_key).clone(),
                            )
                            .await
                        {
                            error!(
                                msg_type = "Abort",
                                request_id = %self.id,
                                error = %e,
                                "Failed to abort request"
                            );
                            self.match_error(ctx, e).await;
                        }
                    }
                    RequestManagerState::End => {
                        // The previous request already finished: the
                        // subject-level abort belongs to the next request
                        // still admitted in the handler queue.
                        match ctx.get_parent::<RequestHandler>().await {
                            Ok(handler) => {
                                if let Err(e) = handler
                                    .tell(RequestHandlerMessage::AbortQueued {
                                        subject_id: self.subject_id.clone(),
                                    })
                                    .await
                                {
                                    debug!(
                                        msg_type = "ManualAbort",
                                        subject_id = %self.subject_id,
                                        error = %e,
                                        "Failed to forward queued manual abort"
                                    );
                                }
                            }
                            Err(e) => {
                                debug!(
                                    msg_type = "ManualAbort",
                                    subject_id = %self.subject_id,
                                    error = %e,
                                    "Request handler unavailable for queued abort"
                                );
                            }
                        }
                    }
                    _ => {
                        debug!(
                            msg_type = "ManualAbort",
                            request_id = %self.id,
                            state = ?self.state,
                            "Request in non-abortable state, ignored"
                        );
                    }
                }

                return Ok(());
            }
            RequestManagerMessage::PurgeStorage => {
                purge_storage(ctx).await?;

                debug!(
                    msg_type = "PurgeStorage",
                    subject_id = %self.subject_id,
                    "Purged request manager storage"
                );

                return Ok(());
            }
            RequestManagerMessage::WatchdogFire { generation, phase } => {
                self.handle_watchdog_fire(ctx, generation, phase).await?;

                return Ok(());
            }
            RequestManagerMessage::FirstRun {
                command,
                request,
                request_id,
            } => {
                self.id = request_id.clone();
                self.begin_request_metrics();
                debug!(
                    msg_type = "FirstRun",
                    request_id = %request_id,
                    command = ?command,
                    "First run of request manager"
                );
                self.on_event(
                    RequestManagerEvent::SafeState { command, request },
                    ctx,
                )
                .await;

                if let Err(e) = self.match_command(ctx).await {
                    error!(
                        msg_type = "FirstRun",
                        request_id = %self.id,
                        error = %e,
                        "Failed to execute initial command"
                    );
                    self.match_error(ctx, e).await;
                    return Ok(());
                };
            }
            RequestManagerMessage::Run { request_id } => {
                // Boot resume found no persisted checkpoints: the
                // request never reached intake (or its ephemeral
                // checkpoints were already purged). Nothing to
                // re-drive — release the subject so the handler stops
                // listing it in handling; the live machinery reuses
                // or stops this child from there.
                if matches!(self.state, RequestManagerState::Starting)
                    && self.request.is_none()
                {
                    warn!(
                        request_id = %request_id,
                        subject_id = %self.subject_id,
                        "Run without persisted request: dropping stale handling entry"
                    );
                    if let Err(e) = self.end_request(ctx).await {
                        error!(
                            request_id = %request_id,
                            error = %e,
                            "Failed to release stale handling entry"
                        );
                    }
                    return Ok(());
                }
                self.id = request_id;
                self.ensure_request_metrics_started();

                debug!(
                    msg_type = "Run",
                    request_id = %self.id,
                    state = ?self.state,
                    version = self.version,
                    "Running request manager"
                );
                match self.state.clone() {
                    RequestManagerState::Starting
                    | RequestManagerState::Reboot => {
                        if let Err(e) = self.match_command(ctx).await {
                            error!(
                                msg_type = "Run",
                                request_id = %self.id,
                                state = "Starting/Reboot",
                                error = %e,
                                "Failed to execute command"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        };
                    }
                    RequestManagerState::Compilation => {
                        if let Err(e) = self.build_compilation(ctx).await {
                            error!(
                                msg_type = "Run",
                                request_id = %self.id,
                                state = "Compilation",
                                error = %e,
                                "Failed to build compilation"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        }
                    }
                    RequestManagerState::Evaluation { compile } => {
                        if let Err(e) =
                            self.build_evaluation(ctx, compile).await
                        {
                            error!(
                                msg_type = "Run",
                                request_id = %self.id,
                                state = "Evaluation",
                                error = %e,
                                "Failed to build evaluation"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        }
                    }

                    RequestManagerState::Approval {
                        signed_approval_req,
                        approvers,
                        signers,
                        quorum,
                        ..
                    } => {
                        if let Err(e) = self
                            .run_approval(
                                ctx,
                                signed_approval_req,
                                approvers,
                                signers,
                                quorum,
                            )
                            .await
                        {
                            error!(
                                msg_type = "Run",
                                request_id = %self.id,
                                state = "Approval",
                                error = %e,
                                "Failed to run approval"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        };
                    }

                    RequestManagerState::Validation {
                        request,
                        quorum,
                        init_state,
                        current_request_roles,
                        signers,
                        ..
                    } => {
                        if let Err(e) = self
                            .run_validation(
                                ctx,
                                *request,
                                quorum,
                                signers,
                                init_state,
                                current_request_roles,
                            )
                            .await
                        {
                            error!(
                                msg_type = "Run",
                                request_id = %self.id,
                                state = "Validation",
                                error = %e,
                                "Failed to run validation"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        };
                    }
                    RequestManagerState::UpdateSubject {
                        ledger,
                        distribution_plan,
                    } => {
                        if let Err(e) = self
                            .update_subject(
                                ctx,
                                ledger.clone(),
                                distribution_plan.clone(),
                            )
                            .await
                        {
                            error!(
                                msg_type = "Run",
                                request_id = %self.id,
                                state = "UpdateSubject",
                                error = %e,
                                "Failed to update subject"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        };

                        match self
                            .build_distribution(ctx, ledger, distribution_plan)
                            .await
                        {
                            Ok(in_distribution) => {
                                if !in_distribution
                                    && let Err(e) =
                                        self.finish_request(ctx).await
                                {
                                    error!(
                                        msg_type = "Run",
                                        request_id = %self.id,
                                        state = "UpdateSubject",
                                        error = %e,
                                        "Failed to finish request after build distribution"
                                    );
                                    self.match_error(ctx, e).await;
                                    return Ok(());
                                }
                            }
                            Err(e) => {
                                error!(
                                    msg_type = "Run",
                                    request_id = %self.id,
                                    state = "UpdateSubject",
                                    error = %e,
                                    "Failed to build distribution"
                                );
                                self.match_error(ctx, e).await;
                                return Ok(());
                            }
                        };
                    }
                    RequestManagerState::Distribution {
                        ledger,
                        distribution_plan,
                    } => {
                        match self
                            .build_distribution(ctx, ledger, distribution_plan)
                            .await
                        {
                            Ok(in_distribution) => {
                                if !in_distribution
                                    && let Err(e) =
                                        self.finish_request(ctx).await
                                {
                                    error!(
                                        msg_type = "Run",
                                        request_id = %self.id,
                                        state = "Distribution",
                                        error = %e,
                                        "Failed to finish request after build distribution"
                                    );
                                    self.match_error(ctx, e).await;
                                    return Ok(());
                                }
                            }
                            Err(e) => {
                                error!(
                                    msg_type = "Run",
                                    request_id = %self.id,
                                    state = "Distribution",
                                    error = %e,
                                    "Failed to build distribution"
                                );
                                self.match_error(ctx, e).await;
                                return Ok(());
                            }
                        };
                    }
                    RequestManagerState::End => {
                        if let Err(e) = self.end_request(ctx).await {
                            error!(
                                msg_type = "Run",
                                request_id = %self.id,
                                state = "End",
                                error = %e,
                                "Failed to end request"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        }
                    }
                };
            }
            RequestManagerMessage::CompilationRes {
                compile_req,
                compile_res,
                request_id,
            } => {
                if request_id == self.id {
                    debug!(
                        msg_type = "CompilationRes",
                        request_id = %self.id,
                        version = self.version,
                        "Compilation result received"
                    );

                    if !matches!(self.state, RequestManagerState::Compilation) {
                        // Benign race: the request already left the
                        // compilation phase (reboot, abort...) while this
                        // response was in flight. Ignore it, do not
                        // crash the node over a late message.
                        warn!(
                            msg_type = "CompilationRes",
                            request_id = %self.id,
                            state = ?self.state,
                            "Late compilation response ignored: the request is no longer in the compilation phase"
                        );
                        return Ok(());
                    }

                    if let Err(e) = self.stop_children(ctx).await {
                        error!(
                            msg_type = "CompilationRes",
                            request_id = %self.id,
                            error = %e,
                            "Failed to stop children"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    };

                    if compile_res.is_ok() {
                        debug!(
                            msg_type = "CompilationRes",
                            request_id = %self.id,
                            "Compilation succeeded, proceeding to evaluation phase"
                        );

                        if let Err(e) = self
                            .build_evaluation(
                                ctx,
                                Some(Box::new((*compile_req, compile_res))),
                            )
                            .await
                        {
                            error!(
                                msg_type = "CompilationRes",
                                request_id = %self.id,
                                error = %e,
                                "Failed to build evaluation"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        }
                    } else {
                        debug!(
                            msg_type = "CompilationRes",
                            request_id = %self.id,
                            "Compilation rejected the contracts, proceeding to validation phase"
                        );

                        let (
                            request,
                            quorum,
                            signers,
                            init_state,
                            current_request_roles,
                        ) = match self
                            .build_validation_req(
                                ctx,
                                Some((*compile_req, compile_res)),
                                None,
                                None,
                            )
                            .await
                        {
                            Ok(data) => data,
                            Err(e) => {
                                error!(
                                    msg_type = "CompilationRes",
                                    request_id = %self.id,
                                    error = %e,
                                    "Failed to build validation request"
                                );
                                self.match_error(ctx, e).await;
                                return Ok(());
                            }
                        };

                        if let Err(e) = self
                            .run_validation(
                                ctx,
                                request,
                                quorum,
                                signers,
                                init_state,
                                current_request_roles,
                            )
                            .await
                        {
                            error!(
                                msg_type = "CompilationRes",
                                request_id = %self.id,
                                error = %e,
                                "Failed to run validation"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        };
                    }
                }
            }
            RequestManagerMessage::EvaluationRes {
                eval_req,
                eval_res,
                request_id,
            } => {
                if request_id == self.id {
                    debug!(
                        msg_type = "EvaluationRes",
                        request_id = %self.id,
                        version = self.version,
                        "Evaluation result received"
                    );

                    let RequestManagerState::Evaluation { compile } =
                        self.state.clone()
                    else {
                        // Benign race: the request already left the
                        // evaluation phase (reboot, abort...) while this
                        // response was in flight. Ignore it, do not
                        // crash the node over a late message.
                        warn!(
                            msg_type = "EvaluationRes",
                            request_id = %self.id,
                            state = ?self.state,
                            "Late evaluation response ignored: the request is no longer in the evaluation phase"
                        );
                        return Ok(());
                    };

                    if let Err(e) = self.stop_children(ctx).await {
                        error!(
                            msg_type = "EvaluationRes",
                            request_id = %self.id,
                            error = %e,
                            "Failed to stop children"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    };

                    if let Some(evaluator_res) =
                        eval_res.evaluator_response_ok()
                        && evaluator_res.appr_required
                    {
                        debug!(
                            msg_type = "EvaluationRes",
                            request_id = %self.id,
                            "Approval required, starting the approval phase"
                        );

                        let (approvers, approvers_quorum) =
                            match get_quorum_and_signers(
                                ctx,
                                &self.subject_id,
                                ProtocolTypes::Approval,
                                SchemaType::Governance,
                                Namespace::new(),
                            )
                            .await
                            {
                                Ok(data) => data,
                                Err(e) => {
                                    error!(
                                        msg_type = "EvaluationRes",
                                        request_id = %self.id,
                                        error = %e,
                                        "Failed to get approvers"
                                    );
                                    self.match_error(ctx, e.into()).await;
                                    return Ok(());
                                }
                            };

                        if approvers.is_empty() {
                            warn!(
                                request_id = %self.id,
                                schema_id = %SchemaType::Governance,
                                "No approvers available for schema"
                            );

                            self.match_error(
                                ctx,
                                RequestManagerError::NoApproversAvailable {
                                    schema_id: SchemaType::Governance
                                        .to_string(),
                                    governance_id: self
                                        .governance_id
                                        .clone()
                                        .unwrap_or_else(|| {
                                            self.subject_id.clone()
                                        }),
                                },
                            )
                            .await;
                            return Ok(());
                        }

                        let signed_approval_req = match self
                            .build_request_appro(
                                ctx,
                                (*eval_req).clone(),
                                evaluator_res,
                            )
                            .await
                        {
                            Ok(signed_approval_req) => signed_approval_req,
                            Err(e) => {
                                error!(
                                    msg_type = "EvaluationRes",
                                    request_id = %self.id,
                                    error = %e,
                                    "Failed to build approval request"
                                );
                                self.match_error(ctx, e).await;
                                return Ok(());
                            }
                        };

                        let (signers, quorum) = match get_quorum_and_signers(
                            ctx,
                            &self.subject_id,
                            ProtocolTypes::Validation,
                            SchemaType::Governance,
                            Namespace::new(),
                        )
                        .await
                        {
                            Ok(data) => data,
                            Err(e) => {
                                error!(
                                    msg_type = "EvaluationRes",
                                    request_id = %self.id,
                                    error = %e,
                                    "Failed to get validators"
                                );
                                self.match_error(ctx, e.into()).await;
                                return Ok(());
                            }
                        };

                        if signers.is_empty() {
                            warn!(
                                request_id = %self.id,
                                schema_id = %SchemaType::Governance,
                                "No validators available for schema"
                            );

                            self.match_error(
                                ctx,
                                RequestManagerError::NoValidatorsAvailable {
                                    schema_id: SchemaType::Governance
                                        .to_string(),
                                    governance_id: self
                                        .governance_id
                                        .clone()
                                        .unwrap_or_else(|| {
                                            self.subject_id.clone()
                                        }),
                                },
                            )
                            .await;
                            return Ok(());
                        }

                        let approvers = RoleDataRegister {
                            workers: approvers,
                            quorum: approvers_quorum,
                        };

                        self.on_event(
                            RequestManagerEvent::UpdateState {
                                state: Box::new(
                                    RequestManagerState::Approval {
                                        signed_approval_req:
                                            signed_approval_req.clone(),
                                        compile: compile.clone(),
                                        eval: Box::new((
                                            (*eval_req).clone(),
                                            eval_res.clone(),
                                        )),
                                        signers: signers.clone(),
                                        quorum: quorum.clone(),
                                        approvers: approvers.clone(),
                                    },
                                ),
                            },
                            ctx,
                        )
                        .await;

                        if let Err(e) = self
                            .run_approval(
                                ctx,
                                signed_approval_req,
                                approvers,
                                signers,
                                quorum,
                            )
                            .await
                        {
                            error!(
                                msg_type = "EvaluationRes",
                                request_id = %self.id,
                                error = %e,
                                "Failed to run approval"
                            );
                            self.match_error(ctx, e).await;
                        }
                        return Ok(());
                    }

                    debug!(
                        msg_type = "EvaluationRes",
                        request_id = %self.id,
                        "Approval not required, proceeding to validation phase"
                    );
                    let (compile, eval) = (
                        compile.map(|compile| *compile),
                        Some((*eval_req, eval_res)),
                    );

                    let (
                        request,
                        quorum,
                        signers,
                        init_state,
                        current_request_roles,
                    ) = match self
                        .build_validation_req(ctx, compile, eval, None)
                        .await
                    {
                        Ok(data) => data,
                        Err(e) => {
                            error!(
                                msg_type = "EvaluationRes",
                                request_id = %self.id,
                                error = %e,
                                "Failed to build validation request"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        }
                    };

                    if let Err(e) = self
                        .run_validation(
                            ctx,
                            request,
                            quorum,
                            signers,
                            init_state,
                            current_request_roles,
                        )
                        .await
                    {
                        error!(
                            msg_type = "EvaluationRes",
                            request_id = %self.id,
                            error = %e,
                            "Failed to run validation"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    };
                }
            }
            RequestManagerMessage::ValidationRes {
                val_res,
                val_req,
                request_id,
                approval_data,
            } => {
                if request_id == self.id {
                    debug!(
                        msg_type = "ValidationRes",
                        request_id = %self.id,
                        version = self.version,
                        "Validation result received"
                    );

                    let distribution_plan = match &self.state {
                        RequestManagerState::Validation {
                            distribution_plan,
                            ..
                        } => distribution_plan.clone(),
                        _ => {
                            // Benign race: the request already left the
                            // validation phase (reboot, abort...) while
                            // this response was in flight. Ignore it, do
                            // not crash the node over a late message.
                            warn!(
                                msg_type = "ValidationRes",
                                request_id = %self.id,
                                state = ?self.state,
                                "Late validation response ignored: the request is no longer in the validation phase"
                            );
                            return Ok(());
                        }
                    };

                    let had_approval = matches!(
                        val_req.as_ref(),
                        ValidationReq::Event { actual_protocols, .. }
                        if actual_protocols.needs_approval()
                    );

                    if let Err(e) = self.stop_children(ctx).await {
                        error!(
                            msg_type = "ValidationRes",
                            request_id = %self.id,
                            error = %e,
                            "Failed to stop children"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    };

                    let signed_ledger = match self
                        .build_ledger(
                            ctx,
                            *val_req,
                            val_res,
                            approval_data.map(|approval_data| *approval_data),
                            distribution_plan.clone(),
                        )
                        .await
                    {
                        Ok(signed_ledger) => signed_ledger,
                        Err(e) => {
                            error!(
                                msg_type = "ValidationRes",
                                request_id = %self.id,
                                error = %e,
                                "Failed to build ledger"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        }
                    };

                    if let Err(e) = self
                        .update_subject(
                            ctx,
                            signed_ledger.clone(),
                            distribution_plan.clone(),
                        )
                        .await
                    {
                        error!(
                            msg_type = "ValidationRes",
                            request_id = %self.id,
                            error = %e,
                            "Failed to update subject"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    };

                    // The event committed: the approvers' pending state
                    // for this request is obsolete now. Sweeping it
                    // earlier could drop live votes for a request whose
                    // ledger build or commit then failed.
                    if had_approval
                        && let Err(e) =
                            make_obsolete(ctx, &self.subject_id).await
                    {
                        warn!(
                            request_id = %self.id,
                            error = %e,
                            "Failed to mark approval obsolete after commit"
                        );
                    }

                    match self
                        .build_distribution(
                            ctx,
                            signed_ledger,
                            distribution_plan,
                        )
                        .await
                    {
                        Ok(in_distribution) => {
                            if !in_distribution
                                && let Err(e) = self.finish_request(ctx).await
                            {
                                error!(
                                    msg_type = "ValidationRes",
                                    request_id = %self.id,
                                    error = %e,
                                    "Failed to finish request after build distribution"
                                );
                                self.match_error(ctx, e).await;
                                return Ok(());
                            }
                        }
                        Err(e) => {
                            error!(
                                msg_type = "ValidationRes",
                                request_id = %self.id,
                                error = %e,
                                "Failed to build distribution"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        }
                    };
                }
            }
            RequestManagerMessage::ApprovalClosed {
                request_id,
                approval_data,
            } => {
                if request_id == self.id {
                    debug!(
                        msg_type = "ApprovalClosed",
                        request_id = %self.id,
                        version = self.version,
                        "Approval phase closed, entering validation"
                    );

                    let RequestManagerState::Approval { compile, eval, .. } =
                        self.state.clone()
                    else {
                        // Benign race: the request already left the
                        // approval phase (reboot, abort...) while this
                        // notice was in flight.
                        warn!(
                            msg_type = "ApprovalClosed",
                            request_id = %self.id,
                            state = ?self.state,
                            "Late approval close ignored: the request is no longer in the approval phase"
                        );
                        return Ok(());
                    };

                    if let Err(e) = self.stop_children(ctx).await {
                        error!(
                            msg_type = "ApprovalClosed",
                            request_id = %self.id,
                            error = %e,
                            "Failed to stop children"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    };

                    let (
                        request,
                        quorum,
                        signers,
                        init_state,
                        current_request_roles,
                    ) = match self
                        .build_validation_req(
                            ctx,
                            compile.map(|compile| *compile),
                            Some(*eval),
                            Some(*approval_data),
                        )
                        .await
                    {
                        Ok(data) => data,
                        Err(e) => {
                            error!(
                                msg_type = "ApprovalClosed",
                                request_id = %self.id,
                                error = %e,
                                "Failed to build validation request"
                            );
                            self.match_error(ctx, e).await;
                            return Ok(());
                        }
                    };

                    if let Err(e) = self
                        .run_validation(
                            ctx,
                            request,
                            quorum,
                            signers,
                            init_state,
                            current_request_roles,
                        )
                        .await
                    {
                        error!(
                            msg_type = "ApprovalClosed",
                            request_id = %self.id,
                            error = %e,
                            "Failed to run validation"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    };
                }
            }
            RequestManagerMessage::FinishRequest { request_id } => {
                if request_id == self.id {
                    debug!(
                        msg_type = "FinishRequest",
                        request_id = %self.id,
                        version = self.version,
                        "Finishing request"
                    );

                    if let Err(e) = self.stop_children(ctx).await {
                        error!(
                            msg_type = "FinishRequest",
                            request_id = %self.id,
                            error = %e,
                            "Failed to stop children"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    };

                    if let Err(e) = self.finish_request(ctx).await {
                        error!(
                            msg_type = "FinishRequest",
                            request_id = %self.id,
                            error = %e,
                            "Failed to finish request"
                        );
                        self.match_error(ctx, e).await;
                        return Ok(());
                    }
                }
            }
        }

        Ok(())
    }

    async fn on_event(
        &mut self,
        event: RequestManagerEvent,
        ctx: &mut ActorContext<Self>,
    ) {
        let event_type = match &event {
            RequestManagerEvent::Finish => "Finish",
            RequestManagerEvent::UpdateState { .. } => "UpdateState",
            RequestManagerEvent::UpdateVersion { .. } => "UpdateVersion",
            RequestManagerEvent::SafeState { .. } => "SafeState",
        };

        // Tracker managers persist only the two recovery checkpoints:
        // intake (SafeState, to restart from zero) and the committed
        // ledger (Distribution state, to resume distribution with
        // identical bytes). Everything else applies in memory.
        let checkpoint = match &event {
            RequestManagerEvent::SafeState { .. } => true,
            RequestManagerEvent::UpdateState { state } => {
                matches!(**state, RequestManagerState::Distribution { .. })
            }
            _ => false,
        };
        if self.durable || checkpoint {
            if let Err(e) = self.persist(event, ctx).await {
                error!(
                    msg_type = "PersistEvent",
                    event_type = event_type,
                    request_id = %self.id,
                    error = %e,
                    "Failed to persist event"
                );
                crash_system(ctx, e).await;
            };
            return;
        }

        // Same post-state as the persist path, without touching disk.
        if let Err(e) =
            Self::apply(self.state(), &event).map(|state| self.set_state(state))
        {
            error!(
                msg_type = "ApplyEvent",
                event_type = event_type,
                request_id = %self.id,
                error = %e,
                "Failed to apply ephemeral event"
            );
            crash_system(ctx, e).await;
        };
    }
}

#[async_trait]
impl PersistentActor for RequestManager {
    type InitParams = InitRequestManager;
    type State = Self;

    /// Pruned event log: only the latest snapshot plus pending
    /// events touch disk. History nobody replays is deleted with
    /// every snapshot instead of accumulating forever.
    fn prune_events_on_snapshot() -> bool {
        true
    }

    fn create_initial(params: Self::InitParams) -> Self {
        Self {
            retry_diff: 0,
            retry_timeout: 0,
            request_started_at: None,
            current_phase: None,
            current_phase_started_at: None,
            watchdog_generation: 0,
            watchdog_budget_secs: 0,
            watchdog_timer: None,
            durable: params.durable,
            our_key: params.our_key,
            id: DigestIdentifier::default(),
            subject_id: params.subject_id,
            governance_id: params.governance_id,
            command: ReqManInitMessage::Evaluate,
            request: None,
            state: RequestManagerState::Starting,
            version: 0,
            helpers: Some(params.helpers),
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
            RequestManagerEvent::Finish => {
                debug!(
                    event_type = "Finish",
                    request_id = %inner.id,
                    "Applying finish event"
                );
                inner.state = RequestManagerState::End;
                inner.request = None;
                inner.id = DigestIdentifier::default();
            }
            RequestManagerEvent::UpdateState { state } => {
                debug!(
                    event_type = "UpdateState",
                    request_id = %inner.id,
                    old_state = ?inner.state,
                    new_state = ?state,
                    "Applying state update"
                );
                inner.state = *state.clone()
            }
            RequestManagerEvent::UpdateVersion { version } => {
                debug!(
                    event_type = "UpdateVersion",
                    request_id = %inner.id,
                    old_version = inner.version,
                    new_version = version,
                    "Applying version update"
                );
                inner.state = RequestManagerState::Starting;
                inner.version = *version
            }
            RequestManagerEvent::SafeState { command, request } => {
                debug!(
                    event_type = "SafeState",
                    request_id = %inner.id,
                    command = ?command,
                    "Applying safe state"
                );
                inner.version = 0;
                inner.retry_diff = 0;
                inner.retry_timeout = 0;
                inner.state = RequestManagerState::Starting;
                inner.request = Some(request.clone());
                inner.command = command.clone();
            }
        };

        Ok(state)
    }

    fn state(&self) -> Arc<Self::State> {
        Arc::new(self.clone())
    }

    fn set_state(&mut self, state: Arc<Self::State>) {
        let state = &*state;
        self.command.clone_from(&state.command);
        self.request.clone_from(&state.request);
        self.state.clone_from(&state.state);
        self.version = state.version;
    }
}

#[async_trait]
impl Storable for RequestManager {}
