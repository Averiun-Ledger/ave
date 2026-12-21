use async_trait::async_trait;
use ave_actors::PersistentActor;
use ave_actors::{
    Actor, ActorContext, ActorError, ActorPath, Event, Handler, Message,
    Response,
};
use ave_common::Namespace;
use ave_common::bridge::request::{
    ApprovalState, ApprovalStateRes, EventRequestType,
};
use ave_common::identity::{
    DigestIdentifier, HashAlgorithm, PublicKey, Signed, TimeStamp, hash_borsh,
};
use ave_common::request::EventRequest;
use ave_common::response::{
    RequestState, RequestsInManager, RequestsInManagerSubject,
};

use borsh::{BorshDeserialize, BorshSerialize};
use error::RequestHandlerError;
use manager::{RequestManager, RequestManagerMessage};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tracing::{Span, debug, error, info_span, warn};
use types::ReqManInitMessage;

use crate::approval::persist::{
    ApprPersist, ApprPersistMessage, ApprPersistResponse,
};
use crate::approval::request::StoredApproval;
use crate::db::Storable;
use crate::governance::events::GovernanceEvent;
use crate::governance::model::{HashThisRole, RoleTypes};
use crate::helpers::db::ExternalDB;
use crate::helpers::network::service::NetworkSender;
use crate::metrics::try_core_metrics;
use crate::model::common::node::{
    get_subject_data, i_owner_new_owner, wait_governance_ready,
};
use crate::model::common::subject::{
    get_schema_viewpoints, get_tracker_visibility_state, get_version, has_role,
};
use crate::model::common::{
    check_subject_creation, crash_system, send_to_tracking,
    viewpoints::validate_fact_viewpoints,
};
use crate::node::{Node, NodeMessage, NodeResponse, SubjectData};
use crate::request::manager::InitRequestManager;
use crate::request::tracking::{
    RequestTracking, RequestTrackingMessage, RequestTrackingResponse,
};
use crate::system::ConfigHelper;

pub mod error;
pub mod manager;
pub mod reboot;
pub mod tracking;
pub mod types;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestData {
    pub request_id: DigestIdentifier,
    pub subject_id: DigestIdentifier,
}

/// Error text recorded for a request cancelled through
/// `Api::manual_request_abort`, shared by active and queued requests.
pub(crate) const MANUAL_ABORT_ERROR: &str =
    "The user manually aborted the request";

/// Maximum queued requests per subject: bounds the memory and disk a
/// single authorized signer can force the handler to persist, while
/// staying well above legitimate bursts (bursts of hundreds of events
/// are a normal workload).
const MAX_QUEUED_REQUESTS_PER_SUBJECT: usize = 1024;

/// Create attempts per request before failing loud. Retries go by
/// message (never sleeping in this funnel actor): each failed
/// attempt re-checks the maps, so arrivals colliding on a stopping
/// child serialize into owner + queued instead of erroring.
const MAX_CHILD_CREATE_ATTEMPTS: usize = 10;

/// Delay between create retries. Teardown is milliseconds; anything
/// longer means the stop itself is stuck — the attempts run out and
/// the last one fails loud instead.
const CHILD_CREATE_RETRY_DELAY_MS: u64 = 500;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestHandler {
    #[serde(skip)]
    helpers: Option<(HashAlgorithm, Arc<NetworkSender>)>,
    #[serde(skip)]
    our_key: Arc<PublicKey>,
    handling: HashMap<DigestIdentifier, DigestIdentifier>,
    in_queue: HashMap<DigestIdentifier, VecDeque<QueuedRequest>>,
}

/// One queued request: shared payload plus its id.
type QueuedRequest = (Arc<Signed<EventRequest>>, DigestIdentifier);

/// Owned handoff for one queue/create attempt: the funnel
/// signature stays narrow no matter how many attempt-scoped values
/// travel together.
struct QueueRequest {
    request: Arc<Signed<EventRequest>>,
    request_id: DigestIdentifier,
    subject_id: DigestIdentifier,
    is_gov: bool,
    governance_id: Option<DigestIdentifier>,
    attempts_left: usize,
}

impl BorshSerialize for RequestHandler {
    fn serialize<W: std::io::Write>(
        &self,
        writer: &mut W,
    ) -> std::io::Result<()> {
        // Serialize only the fields we want to persist, skipping 'owner'
        BorshSerialize::serialize(&self.handling, writer)?;
        BorshSerialize::serialize(&self.in_queue, writer)?;
        Ok(())
    }
}

impl BorshDeserialize for RequestHandler {
    fn deserialize_reader<R: std::io::Read>(
        reader: &mut R,
    ) -> std::io::Result<Self> {
        // Deserialize the persisted fields
        let handling =
            HashMap::<DigestIdentifier, DigestIdentifier>::deserialize_reader(
                reader,
            )?;
        let in_queue =
            HashMap::<DigestIdentifier, VecDeque<QueuedRequest>>::deserialize_reader(
                reader,
            )?;

        let our_key = Arc::new(PublicKey::default());

        Ok(Self {
            helpers: None,
            our_key,
            handling,
            in_queue,
        })
    }
}

impl RequestHandler {
    async fn check_signer_authorization(
        ctx: &ActorContext<Self>,
        our_key: PublicKey,
        signer: PublicKey,
        governance_id: &DigestIdentifier,
        event_request: &EventRequestType,
        subject_data: SubjectData,
    ) -> Result<(), ActorError> {
        if let SubjectData::Tracker {
            schema_id,
            namespace,
            ..
        } = &subject_data
            && !has_role(
                ctx,
                governance_id,
                HashThisRole::Schema {
                    who: our_key.clone(),
                    role: RoleTypes::Creator,
                    schema_id: schema_id.clone(),
                    namespace: Namespace::from(namespace.clone()),
                },
            )
            .await?
        {
            return Err(ActorError::Functional {
                description: "In tracker events, the node has to be a creator"
                    .to_string(),
            });
        }

        match event_request {
            EventRequestType::Create
            | EventRequestType::Transfer
            | EventRequestType::Confirm
            | EventRequestType::Reject
            | EventRequestType::Eol => {
                if signer != our_key {
                    return Err(ActorError::Functional { description: "In the events of Create, Transfer, Confirm, Reject or EOL, the event must be signed by the node".to_string() });
                }
            }
            EventRequestType::Fact => match subject_data {
                SubjectData::Tracker {
                    schema_id,
                    namespace,
                    ..
                } => {
                    if !has_role(
                        ctx,
                        governance_id,
                        HashThisRole::Schema {
                            who: signer,
                            role: RoleTypes::Issuer,
                            schema_id,
                            namespace: Namespace::from(namespace),
                        },
                    )
                    .await?
                    {
                        return Err(ActorError::Functional {
                            description:
                                "In fact events, the signer has to be an issuer"
                                    .to_string(),
                        });
                    }
                }
                SubjectData::Governance { .. } => {
                    if !has_role(
                        ctx,
                        governance_id,
                        HashThisRole::Gov {
                            who: signer,
                            role: RoleTypes::Issuer,
                        },
                    )
                    .await?
                    {
                        return Err(ActorError::Functional {
                            description:
                                "In fact events, the signer has to be an issuer"
                                    .to_string(),
                        });
                    }
                }
            },
        }

        Ok(())
    }

    async fn queued_event(
        ctx: &ActorContext<Self>,
        subject_id: &DigestIdentifier,
    ) -> Result<(), ActorError> {
        let request_actor = ctx.reference().await?;
        request_actor
            .tell(RequestHandlerMessage::PopQueue {
                subject_id: subject_id.to_owned(),
            })
            .await
    }

    async fn error_queue_handling(
        &mut self,
        ctx: &mut ActorContext<Self>,
        error: String,
        subject_id: &DigestIdentifier,
        request_id: &DigestIdentifier,
    ) -> Result<(), ActorError> {
        if let Some(metrics) = try_core_metrics() {
            metrics.observe_request_invalid();
        }

        self.on_event(
            RequestHandlerEvent::Invalid {
                subject_id: subject_id.to_owned(),
            },
            ctx,
        )
        .await;

        send_to_tracking(
            ctx,
            RequestTrackingMessage::UpdateState {
                request_id: request_id.clone(),
                state: RequestState::Invalid {
                    error,
                    sn: None,
                    subject_id: subject_id.to_string(),
                    who: self.our_key.to_string(),
                },
            },
        )
        .await?;

        Self::queued_event(ctx, subject_id).await
    }

    async fn change_approval(
        ctx: &ActorContext<Self>,
        subject_id: &DigestIdentifier,
        state: ApprovalStateRes,
        expected_request_id: String,
        expected_version: u64,
        expected_issued_at: u64,
    ) -> Result<StoredApproval, RequestHandlerError> {
        if state == ApprovalStateRes::Obsolete {
            return Err(RequestHandlerError::ObsoleteApproval);
        }

        let approver_path = ActorPath::from(format!(
            "/user/node/subject_manager/{}/approver",
            subject_id
        ));
        let approver_actor = ctx
            .system()
            .get_actor::<ApprPersist>(&approver_path)
            .await
            .map_err(|_| {
                RequestHandlerError::ApprovalNotFound(subject_id.to_string())
            })?;

        // `ask`, not `tell`: the caller must learn whether the vote
        // landed or the request was superseded, instead of assuming
        // success after queueing the message.
        match approver_actor
            .ask(ApprPersistMessage::ChangeResponse {
                response: state.clone(),
                expected_request_id: expected_request_id.clone(),
                expected_version,
                expected_issued_at,
            })
            .await
            .map_err(|_| RequestHandlerError::ApprovalChangeFailed)?
        {
            ApprPersistResponse::Approval {
                request,
                state,
                request_id,
                version,
            } => Ok(StoredApproval {
                request,
                state,
                request_id,
                version,
            }),
            ApprPersistResponse::Conflict {
                request_id,
                version,
                ..
            } => Err(RequestHandlerError::ApprovalConflict {
                subject: subject_id.to_string(),
                expected_request_id,
                expected_version,
                stored_request_id: request_id,
                stored_version: version,
            }),
            ApprPersistResponse::Ok => {
                Err(RequestHandlerError::ApprovalChangeFailed)
            }
        }
    }

    async fn get_approval(
        ctx: &ActorContext<Self>,
        subject_id: &DigestIdentifier,
        state: Option<ApprovalState>,
    ) -> Result<Option<StoredApproval>, RequestHandlerError> {
        let approver_path = ActorPath::from(format!(
            "/user/node/subject_manager/{}/approver",
            subject_id
        ));
        let approver_actor = ctx
            .system()
            .get_actor::<ApprPersist>(&approver_path)
            .await
            .map_err(|_| {
                RequestHandlerError::ApprovalNotFound(subject_id.to_string())
            })?;

        let response = approver_actor
            .ask(ApprPersistMessage::GetApproval { state })
            .await
            .map_err(|_| RequestHandlerError::ApprovalGetFailed)?;

        let res = match response {
            ApprPersistResponse::Ok => None,
            ApprPersistResponse::Approval {
                request,
                state,
                request_id,
                version,
            } => Some(StoredApproval {
                request,
                state,
                request_id,
                version,
            }),
            ApprPersistResponse::Conflict { .. } => {
                return Err(RequestHandlerError::ApprovalGetFailed);
            }
        };

        Ok(res)
    }

    async fn get_all_approvals(
        ctx: &ActorContext<Self>,
        state: Option<ApprovalState>,
    ) -> Result<Vec<StoredApproval>, ActorError> {
        let node_path = ActorPath::from("/user/node");
        let node_actor = ctx.system().get_actor::<Node>(&node_path).await?;
        let response = node_actor.ask(NodeMessage::GetGovernances).await?;
        let vec = match response {
            NodeResponse::Governances(govs) => govs,
            _ => {
                return Err(ActorError::UnexpectedResponse {
                    path: node_path,
                    expected: "NodeResponse::Governances".to_string(),
                });
            }
        };

        // One ask per governance, all in flight at once: the serial
        // loop held the central handler for the whole fan-out.
        // Failures keep the sequential semantics (first error in
        // governance order aborts); a missing approver is skipped
        // and a conflicted one carries no vote to report.
        let queries = vec.iter().map(|governance| {
            let approver_path = ActorPath::from(format!(
                "/user/node/subject_manager/{}/approver",
                governance
            ));
            let state = state.clone();
            async move {
                let Some(approver_actor) = ctx
                    .system()
                    .get_actor::<ApprPersist>(&approver_path)
                    .await
                    .ok()
                else {
                    return Ok::<Option<StoredApproval>, ActorError>(None);
                };
                let response = approver_actor
                    .ask(ApprPersistMessage::GetApproval { state })
                    .await?;
                let approval = match response {
                    ApprPersistResponse::Ok => None,
                    ApprPersistResponse::Approval {
                        request,
                        state,
                        request_id,
                        version,
                    } => Some(StoredApproval {
                        request,
                        state,
                        request_id,
                        version,
                    }),
                    ApprPersistResponse::Conflict { .. } => None,
                };
                Ok(approval)
            }
        });
        let mut responses = Vec::with_capacity(vec.len());
        for answer in futures::future::join_all(queries).await {
            if let Some(approval) = answer? {
                responses.push(approval);
            }
        }

        Ok(responses)
    }

    async fn check_owner_new_owner(
        ctx: &ActorContext<Self>,
        request: &EventRequest,
    ) -> Result<(), RequestHandlerError> {
        match request {
            EventRequest::Create(..) => {}
            EventRequest::Fact(..)
            | EventRequest::Transfer(..)
            | EventRequest::EOL(..) => {
                let subject_id = request.get_subject_id();
                let (i_owner, i_new_owner) =
                    i_owner_new_owner(ctx, &subject_id).await?;
                if !i_owner {
                    return Err(RequestHandlerError::NotOwner(
                        subject_id.to_string(),
                    ));
                }

                if i_new_owner.is_some() {
                    return Err(RequestHandlerError::PendingNewOwner(
                        subject_id.to_string(),
                    ));
                }
            }
            EventRequest::Confirm(..) | EventRequest::Reject(..) => {
                let subject_id = request.get_subject_id();
                let (i_owner, i_new_owner) =
                    i_owner_new_owner(ctx, &subject_id).await?;
                if i_owner {
                    return Err(RequestHandlerError::IsOwner(
                        subject_id.to_string(),
                    ));
                }

                if let Some(new_owner) = i_new_owner {
                    if !new_owner {
                        return Err(RequestHandlerError::NotNewOwner(
                            subject_id.to_string(),
                        ));
                    }
                } else {
                    return Err(RequestHandlerError::NoNewOwnerPending(
                        subject_id.to_string(),
                    ));
                }
            }
        };
        Ok(())
    }

    fn check_event_request(
        request: &EventRequest,
        is_gov: bool,
    ) -> Result<(), RequestHandlerError> {
        match request {
            EventRequest::Create(create_request) => {
                if let Some(name) = &create_request.name
                    && (name.is_empty() || name.len() > 100)
                {
                    return Err(RequestHandlerError::InvalidName);
                }

                if let Some(description) = &create_request.description
                    && (description.is_empty() || description.len() > 200)
                {
                    return Err(RequestHandlerError::InvalidDescription);
                }

                if !create_request.schema_id.is_valid_in_request() {
                    return Err(RequestHandlerError::InvalidSchemaId);
                }

                if is_gov {
                    if !create_request.governance_id.is_empty() {
                        return Err(
                            RequestHandlerError::GovernanceIdMustBeEmpty,
                        );
                    }

                    if !create_request.namespace.is_empty() {
                        return Err(RequestHandlerError::NamespaceMustBeEmpty);
                    }
                } else if create_request.governance_id.is_empty() {
                    return Err(RequestHandlerError::GovernanceIdRequired);
                }
            }
            EventRequest::Transfer(transfer_request) => {
                if transfer_request.new_owner.is_empty() {
                    return Err(RequestHandlerError::TransferNewOwnerEmpty);
                }
            }
            EventRequest::Confirm(confirm_request) => {
                if is_gov {
                    if let Some(name_old_owner) =
                        &confirm_request.name_old_owner
                        && name_old_owner.is_empty()
                    {
                        return Err(
                            RequestHandlerError::ConfirmNameOldOwnerEmpty,
                        );
                    }
                } else if confirm_request.name_old_owner.is_some() {
                    return Err(
                        RequestHandlerError::ConfirmTrackerNameOldOwner,
                    );
                }
            }
            EventRequest::Fact(fact_request) => {
                if let Err(reason) = fact_request.payload.validate() {
                    return Err(RequestHandlerError::InvalidFactPayload(
                        reason,
                    ));
                }

                if is_gov && !fact_request.viewpoints.is_empty() {
                    return Err(
                        RequestHandlerError::GovFactViewpointsNotAllowed,
                    );
                }

                if is_gov
                    && serde_json::from_value::<GovernanceEvent>(
                        fact_request.payload.0.clone(),
                    )
                    .is_err()
                {
                    return Err(RequestHandlerError::GovFactInvalidEvent);
                }
            }
            EventRequest::Reject(..) | EventRequest::EOL(..) => {}
        }

        Ok(())
    }

    async fn check_fact_viewpoints(
        ctx: &ActorContext<Self>,
        request: &EventRequest,
        subject_data: &SubjectData,
    ) -> Result<(), RequestHandlerError> {
        let EventRequest::Fact(fact_request) = request else {
            return Ok(());
        };

        match subject_data {
            SubjectData::Governance { .. } => validate_fact_viewpoints(
                &fact_request.viewpoints,
                &ave_common::SchemaType::Governance,
                None,
            )
            .map_err(RequestHandlerError::InvalidTrackerFactViewpoints),
            SubjectData::Tracker {
                governance_id,
                schema_id,
                ..
            } => {
                let viewpoints = get_schema_viewpoints(
                    ctx,
                    governance_id,
                    schema_id.clone(),
                )
                .await?;
                let Some(viewpoints) = viewpoints else {
                    return Err(RequestHandlerError::Actor(
                        ActorError::FunctionalCritical {
                            description: format!(
                                "schema {} not found in governance {} while validating fact viewpoints",
                                schema_id, governance_id
                            ),
                        },
                    ));
                };

                validate_fact_viewpoints(
                    &fact_request.viewpoints,
                    schema_id,
                    Some(&viewpoints),
                )
                .map_err(RequestHandlerError::InvalidTrackerFactViewpoints)
            }
        }
    }

    async fn check_tracker_ledger_full(
        ctx: &ActorContext<Self>,
        request: &EventRequest,
        subject_data: &SubjectData,
    ) -> Result<(), RequestHandlerError> {
        let SubjectData::Tracker { governance_id, .. } = subject_data else {
            return Ok(());
        };

        if matches!(request, EventRequest::Create(..)) {
            return Ok(());
        }

        let subject_id = request.get_subject_id();
        let visibility_state =
            get_tracker_visibility_state(ctx, governance_id, &subject_id)
                .await?;

        if !visibility_state.is_full() {
            return Err(RequestHandlerError::TrackerLedgerNotFull(
                subject_id.to_string(),
            ));
        }

        Ok(())
    }

    async fn build_subject_data(
        ctx: &ActorContext<Self>,
        request: &EventRequest,
    ) -> Result<SubjectData, RequestHandlerError> {
        let subject_data = match request {
            EventRequest::Create(create_request) => {
                if create_request.schema_id.is_gov() {
                    SubjectData::Governance { active: true }
                } else {
                    SubjectData::Tracker {
                        governance_id: create_request.governance_id.clone(),
                        schema_id: create_request.schema_id.clone(),
                        namespace: create_request.namespace.to_string(),
                        active: true,
                    }
                }
            }
            EventRequest::Fact(..)
            | EventRequest::Transfer(..)
            | EventRequest::Confirm(..)
            | EventRequest::Reject(..)
            | EventRequest::EOL(..) => {
                let subject_id = request.get_subject_id();
                let Some(subject_data) =
                    get_subject_data(ctx, &subject_id).await?
                else {
                    return Err(RequestHandlerError::SubjectDataNotFound(
                        subject_id.to_string(),
                    ));
                };

                subject_data
            }
        };

        Ok(subject_data)
    }

    async fn check_creation(
        ctx: &ActorContext<Self>,
        subject_data: SubjectData,
        event_request: &EventRequestType,
        signer: PublicKey,
    ) -> Result<(), ActorError> {
        match event_request {
            EventRequestType::Create | EventRequestType::Confirm => {
                if let SubjectData::Tracker {
                    governance_id,
                    schema_id,
                    namespace,
                    ..
                } = subject_data
                {
                    let version = get_version(ctx, &governance_id).await?;
                    check_subject_creation(
                        ctx,
                        &governance_id,
                        signer,
                        version,
                        namespace,
                        schema_id,
                    )
                    .await?;
                }
            }
            _ => {}
        }

        Ok(())
    }

    fn build_request_id_subject_id(
        hash: HashAlgorithm,
        request: &Signed<EventRequest>,
    ) -> Result<(DigestIdentifier, DigestIdentifier), RequestHandlerError> {
        match &request.content() {
            EventRequest::Create(..) => {
                let request_id = hash_borsh(
                    &*hash.hasher(),
                    &(request.clone(), TimeStamp::now().as_nanos()),
                )
                .map_err(|e| {
                    RequestHandlerError::RequestIdHash(e.to_string())
                })?;

                let subject_id =
                    hash_borsh(&*hash.hasher(), request).map_err(|e| {
                        RequestHandlerError::SubjectIdHash(e.to_string())
                    })?;

                Ok((request_id, subject_id))
            }
            EventRequest::Fact(..)
            | EventRequest::Transfer(..)
            | EventRequest::Confirm(..)
            | EventRequest::Reject(..)
            | EventRequest::EOL(..) => {
                let request_id = hash_borsh(
                    &*hash.hasher(),
                    &(request.clone(), TimeStamp::now().as_nanos()),
                )
                .map_err(|e| {
                    RequestHandlerError::RequestIdHash(e.to_string())
                })?;

                Ok((request_id, request.content().get_subject_id()))
            }
        }
    }

    async fn handle_queue_request(
        &mut self,
        ctx: &mut ActorContext<Self>,
        queue_request: QueueRequest,
    ) -> Result<(), ActorError> {
        let QueueRequest {
            request,
            request_id,
            subject_id,
            is_gov,
            governance_id,
            attempts_left,
        } = queue_request;
        let Some(helpers) = self.helpers.clone() else {
            let e = " Can not obtain helpers".to_string();

            return Err(ActorError::FunctionalCritical { description: e });
        };

        // The maps say free while a stopping child may still hold its
        // actor name (teardown lags the FinishHandling bookkeeping by
        // milliseconds). Arrivals in that window are admitted to the
        // durable queue first and only then scheduled for promotion:
        // the timer below is memory-only, so acceptance must never
        // depend on it firing.
        let in_handling = self.handling.contains_key(&subject_id);
        let in_queue = self.in_queue.contains_key(&subject_id);

        if in_handling || in_queue {
            // Bounded queue: an authorized signer must not enqueue
            // without limit (the payload is persisted per entry).
            if self.in_queue.get(&subject_id).is_some_and(|queue| {
                queue.len() >= MAX_QUEUED_REQUESTS_PER_SUBJECT
            }) {
                return Err(ActorError::Functional {
                    description: format!(
                        "Request queue for subject {subject_id} is full"
                    ),
                });
            }
            self.on_event(
                RequestHandlerEvent::EventToQueue {
                    subject_id: subject_id.clone(),
                    event: request,
                    request_id: request_id.clone(),
                },
                ctx,
            )
            .await;

            send_to_tracking(
                ctx,
                RequestTrackingMessage::UpdateState {
                    request_id: request_id.clone(),
                    state: RequestState::InQueue,
                },
            )
            .await?;

            // Idle-but-queued: no active request owns a future PopQueue,
            // so schedule a promotion signal or this arrival stalls
            // exactly like the admitted leftovers the boot scan
            // rescues. Active subjects need none: their EndHandling
            // already queued the PopQueue that drives the queue.
            if !in_handling {
                ctx.schedule_once(
                    std::time::Duration::from_millis(
                        CHILD_CREATE_RETRY_DELAY_MS,
                    ),
                    RequestHandlerMessage::PromoteQueue {
                        subject_id: subject_id.clone(),
                        attempts_left: MAX_CHILD_CREATE_ATTEMPTS,
                    },
                )?;
            }

            return Ok(());
        }

        let command = Self::build_req_manager_init_msg(
            &EventRequestType::from(request.content()),
            is_gov,
        );
        let init_data = InitRequestManager {
            our_key: self.our_key.clone(),
            subject_id: subject_id.clone(),
            governance_id: governance_id.clone(),
            helpers: helpers.clone(),
            durable: is_gov,
        };

        match ctx
            .create_child(
                &subject_id.to_string(),
                RequestManager::initial(init_data),
            )
            .await
        {
            Ok(actor) => {
                // `ask`, not `tell`: the handler records handling
                // only after the manager acknowledged intake (its
                // SafeState checkpoint is durable), so a crash in
                // between never leaves a started-but-unrecorded
                // request behind.
                actor
                    .ask(RequestManagerMessage::FirstRun {
                        command,
                        request,
                        request_id: request_id.clone(),
                    })
                    .await?;

                self.on_event(
                    RequestHandlerEvent::EventToHandling {
                        subject_id: subject_id.clone(),
                        request_id: request_id.clone(),
                    },
                    ctx,
                )
                .await;

                send_to_tracking(
                    ctx,
                    RequestTrackingMessage::UpdateState {
                        request_id: request_id.clone(),
                        state: RequestState::Handling,
                    },
                )
                .await?;

                // Start the phase only after Handling is tracked, so a
                // fast phase update can never be overwritten by Handling.
                actor
                    .tell(RequestManagerMessage::Run {
                        request_id: request_id.clone(),
                    })
                    .await?;

                Ok(())
            }
            Err(ActorError::Exists { .. }) => {
                if let Some(metrics) = try_core_metrics() {
                    metrics.observe_request_handler_child_collision();
                }
                if attempts_left == 0 {
                    return Err(ActorError::Functional {
                        description: format!(
                            "Request child for subject {subject_id} \
                             still exists after retries"
                        ),
                    });
                }
                // Durable admission before acceptance: the stopping
                // child may never finish teardown before a crash, and
                // the timer below is memory-only. Persist the payload
                // first so this `Ok` (already answered to the client
                // as accepted) is always backed by the journal; the
                // scheduled signal only promotes what is durable.
                // Retries go by message, never by sleeping here: this
                // actor funnels every subject.
                if self.in_queue.get(&subject_id).is_some_and(|queue| {
                    queue.len() >= MAX_QUEUED_REQUESTS_PER_SUBJECT
                }) {
                    return Err(ActorError::Functional {
                        description: format!(
                            "Request queue for subject {subject_id} is full"
                        ),
                    });
                }
                self.on_event(
                    RequestHandlerEvent::EventToQueue {
                        subject_id: subject_id.clone(),
                        event: request,
                        request_id: request_id.clone(),
                    },
                    ctx,
                )
                .await;

                send_to_tracking(
                    ctx,
                    RequestTrackingMessage::UpdateState {
                        request_id: request_id.clone(),
                        state: RequestState::InQueue,
                    },
                )
                .await?;

                ctx.schedule_once(
                    std::time::Duration::from_millis(
                        CHILD_CREATE_RETRY_DELAY_MS,
                    ),
                    RequestHandlerMessage::PromoteQueue {
                        subject_id: subject_id.clone(),
                        attempts_left: attempts_left - 1,
                    },
                )?;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    const fn build_req_manager_init_msg(
        event_request: &EventRequestType,
        is_gov: bool,
    ) -> ReqManInitMessage {
        match event_request {
            EventRequestType::Create => ReqManInitMessage::Validate,
            EventRequestType::Fact => ReqManInitMessage::Evaluate,
            EventRequestType::Transfer => ReqManInitMessage::Evaluate,
            EventRequestType::Confirm => {
                if is_gov {
                    ReqManInitMessage::Evaluate
                } else {
                    ReqManInitMessage::Validate
                }
            }
            EventRequestType::Reject => ReqManInitMessage::Validate,
            EventRequestType::Eol => ReqManInitMessage::Validate,
        }
    }

    async fn check_in_queue(
        ctx: &ActorContext<Self>,
        request: &Signed<EventRequest>,
        our_key: PublicKey,
    ) -> Result<bool, RequestHandlerError> {
        if let EventRequest::Create(..) = request.content() {
            return Err(RequestHandlerError::CreationNotQueued);
        }

        // Owner check and subject data are independent: ask together.
        let ((), subject_data) = tokio::try_join!(
            Self::check_owner_new_owner(ctx, request.content()),
            Self::build_subject_data(ctx, request.content())
        )?;
        let event_request_type = EventRequestType::from(request.content());
        let signer = request.signature().signer.clone();
        let governance_id = subject_data
            .get_governance_id()
            .unwrap_or_else(|| request.content().get_subject_id());
        let is_gov = subject_data.get_schema_id().is_gov();

        if !subject_data.get_active() {
            return Err(RequestHandlerError::SubjectNotActive(
                request.content().get_subject_id().to_string(),
            ));
        }

        // The remaining checks only read shared state: ask together.
        // `check_creation` is a no-op outside Create/Confirm, so it
        // runs after — cheap and out of the hot Fact path.
        tokio::try_join!(
            Self::check_tracker_ledger_full(
                ctx,
                request.content(),
                &subject_data
            ),
            async {
                Self::check_signer_authorization(
                    ctx,
                    our_key,
                    signer.clone(),
                    &governance_id,
                    &event_request_type,
                    subject_data.clone(),
                )
                .await
                .map_err(RequestHandlerError::from)
            },
            Self::check_fact_viewpoints(ctx, request.content(), &subject_data)
        )?;

        Self::check_creation(ctx, subject_data, &event_request_type, signer)
            .await?;

        Ok(is_gov)
    }

    async fn in_queue_to_handling(
        &mut self,
        ctx: &mut ActorContext<Self>,
        request: Arc<Signed<EventRequest>>,
        request_id: &DigestIdentifier,
        is_gov: bool,
    ) -> Result<(), ActorError> {
        let command = Self::build_req_manager_init_msg(
            &EventRequestType::from(request.content()),
            is_gov,
        );
        let subject_id = request.content().get_subject_id();

        let actor = ctx
            .get_child::<RequestManager>(&subject_id.to_string())
            .await?;

        // `ask`, not `tell`: same intake acknowledgement as the
        // direct path before moving queue to handling.
        actor
            .ask(RequestManagerMessage::FirstRun {
                command,
                request,
                request_id: request_id.clone(),
            })
            .await?;

        self.on_event(
            RequestHandlerEvent::EventToHandling {
                subject_id: subject_id.clone(),
                request_id: request_id.clone(),
            },
            ctx,
        )
        .await;

        send_to_tracking(
            ctx,
            RequestTrackingMessage::UpdateState {
                request_id: request_id.clone(),
                state: RequestState::Handling,
            },
        )
        .await?;

        // Start the resumed phase only after Handling is tracked, so a
        // fast phase update can never be overwritten by Handling.
        actor
            .tell(RequestManagerMessage::Run {
                request_id: request_id.clone(),
            })
            .await
    }

    // Drives an admitted-but-idle queue: the front is already
    // durable, so this is only a signal. Mirrors one live PopQueue
    // per front without the volatile hop (invalid fronts pop inline,
    // and a missing child is recreated instead of assumed). Every
    // step re-checks the maps, so concurrent winners are respected:
    // an active handling owns its PopQueue chain and this returns.
    // A cut anywhere replays from durable state on the next signal
    // or boot.
    async fn promote_admitted_queue(
        &mut self,
        ctx: &mut ActorContext<Self>,
        subject_id: &DigestIdentifier,
        attempts_left: usize,
    ) -> Result<(), ActorError> {
        // Someone else is active now: their PopQueue owns the queue.
        if self.handling.contains_key(subject_id) {
            return Ok(());
        }
        let mut attempts_left = attempts_left;
        while !self.handling.contains_key(subject_id) {
            let Some((event, request_id)) = self
                .in_queue
                .get(subject_id)
                .and_then(|queue| queue.front().cloned())
            else {
                return Ok(());
            };
            let subject_data = get_subject_data(ctx, subject_id).await?;
            let governance_id = subject_data
                .as_ref()
                .and_then(|data| data.get_governance_id());
            let durable = subject_data
                .as_ref()
                .is_none_or(|data| data.get_schema_id().is_gov());
            if let Some(governance_id) = &governance_id
                && let Err(e) = wait_governance_ready(ctx, governance_id).await
            {
                error!(
                    "Request handler promote timed out waiting for governance readiness"
                );
                return Err(e);
            }
            let is_gov = match Self::check_in_queue(
                ctx,
                &event,
                (*self.our_key).clone(),
            )
            .await
            {
                Ok(is_gov) => is_gov,
                Err(e) => {
                    if let Some(metrics) = try_core_metrics() {
                        metrics.observe_request_invalid();
                    }
                    self.on_event(
                        RequestHandlerEvent::Invalid {
                            subject_id: subject_id.clone(),
                        },
                        ctx,
                    )
                    .await;
                    send_to_tracking(
                        ctx,
                        RequestTrackingMessage::UpdateState {
                            request_id: request_id.clone(),
                            state: RequestState::Invalid {
                                error: e.to_string(),
                                sn: None,
                                subject_id: subject_id.to_string(),
                                who: self.our_key.to_string(),
                            },
                        },
                    )
                    .await?;
                    continue;
                }
            };
            let Some(helpers) = self.helpers.clone() else {
                let e = " Can not obtain helpers".to_string();
                return Err(ActorError::FunctionalCritical { description: e });
            };
            match ctx
                .create_child(
                    &subject_id.to_string(),
                    RequestManager::initial(InitRequestManager {
                        our_key: self.our_key.clone(),
                        subject_id: subject_id.clone(),
                        governance_id,
                        helpers,
                        durable,
                    }),
                )
                .await
            {
                Ok(_) => {}
                Err(ActorError::Exists { .. }) => {
                    if let Some(metrics) = try_core_metrics() {
                        metrics.observe_request_handler_child_collision();
                    }
                    // Name still held by teardown: roll the signal
                    // while attempts last. The admission stays durable
                    // either way; exhaustion below keeps it pending
                    // loudly instead of failing an already-accepted
                    // request invisibly.
                    if attempts_left == 0 {
                        error!(
                            msg_type = "PromoteQueue",
                            subject_id = %subject_id,
                            request_id = %request_id,
                            "Admitted request still blocked by stopping child after retries; keeping it queued"
                        );
                        return Ok(());
                    }
                    attempts_left -= 1;
                    ctx.schedule_once(
                        std::time::Duration::from_millis(
                            CHILD_CREATE_RETRY_DELAY_MS,
                        ),
                        RequestHandlerMessage::PromoteQueue {
                            subject_id: subject_id.clone(),
                            attempts_left,
                        },
                    )?;
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
            if let Err(e) = self
                .in_queue_to_handling(ctx, event, &request_id, is_gov)
                .await
            {
                error!(
                    msg_type = "PromoteQueue",
                    subject_id = %subject_id,
                    request_id = %request_id,
                    error = %e,
                    "Failed to activate admitted queue"
                );
                return Err(e);
            }
        }
        Ok(())
    }

    async fn end_child(
        ctx: &ActorContext<Self>,
        subject_id: &DigestIdentifier,
    ) -> Result<(), ActorError> {
        let actor = ctx
            .get_child::<RequestManager>(&subject_id.to_string())
            .await?;
        actor.ask_stop().await
    }

    async fn request_is_terminal(
        ctx: &ActorContext<Self>,
        request_id: &DigestIdentifier,
    ) -> Option<bool> {
        let path = ActorPath::from("/user/request/tracking");
        let tracking = ctx
            .system()
            .get_actor::<RequestTracking>(&path)
            .await
            .ok()?;
        match tracking
            .ask(RequestTrackingMessage::SearchRequest(request_id.clone()))
            .await
            .ok()?
        {
            RequestTrackingResponse::Info(info) => Some(matches!(
                info.state,
                RequestState::Finish
                    | RequestState::Abort { .. }
                    | RequestState::Invalid { .. }
            )),
            RequestTrackingResponse::NotFound => Some(true),
            _ => None,
        }
    }

    async fn abort_queued_request(
        &mut self,
        ctx: &mut ActorContext<Self>,
        subject_id: &DigestIdentifier,
    ) -> Result<(), ActorError> {
        let Some((_, request_id)) = self
            .in_queue
            .get(subject_id)
            .and_then(|queue| queue.front())
            .cloned()
        else {
            return Ok(());
        };

        self.on_event(
            RequestHandlerEvent::Invalid {
                subject_id: subject_id.clone(),
            },
            ctx,
        )
        .await;

        if let Err(error) = send_to_tracking(
            ctx,
            RequestTrackingMessage::UpdateState {
                request_id: request_id.clone(),
                state: RequestState::Abort {
                    subject_id: subject_id.to_string(),
                    error: MANUAL_ABORT_ERROR.to_owned(),
                    who: self.our_key.to_string(),
                    sn: None,
                },
            },
        )
        .await
        {
            error!(
                msg_type = "AbortQueued",
                subject_id = %subject_id,
                request_id = %request_id,
                error = %error,
                "Failed to track queued request abort"
            );
            return Err(error);
        }

        if !self.handling.contains_key(subject_id) {
            let child_exists = ctx
                .get_child::<RequestManager>(&subject_id.to_string())
                .await
                .is_ok();
            if child_exists {
                Self::queued_event(ctx, subject_id).await?;
            } else if self
                .in_queue
                .get(subject_id)
                .is_some_and(|queue| !queue.is_empty())
            {
                self.promote_admitted_queue(
                    ctx,
                    subject_id,
                    MAX_CHILD_CREATE_ATTEMPTS,
                )
                .await?;
            }
        }

        Ok(())
    }

    async fn manual_abort_request(
        &mut self,
        ctx: &mut ActorContext<Self>,
        subject_id: &DigestIdentifier,
    ) -> Result<(), ActorError> {
        let has_queued = self
            .in_queue
            .get(subject_id)
            .is_some_and(|queue| !queue.is_empty());
        let active_finished = if has_queued {
            match self.handling.get(subject_id) {
                None => true,
                Some(active_id) => Self::request_is_terminal(ctx, active_id)
                    .await
                    .unwrap_or(false),
            }
        } else {
            false
        };

        // Teardown of the previous request lags its FinishHandling
        // bookkeeping. The new request sits admitted in the queue and
        // there is no active request to abort; the subject-level abort
        // applies to that queued front instead of being lost on the
        // finishing manager.
        if has_queued && active_finished {
            return self.abort_queued_request(ctx, subject_id).await;
        }

        match ctx
            .get_child::<RequestManager>(&subject_id.to_string())
            .await
        {
            Ok(actor) => {
                if let Err(error) =
                    actor.tell(RequestManagerMessage::ManualAbort).await
                {
                    warn!(
                        msg_type = "ManualAbort",
                        subject_id = %subject_id,
                        error = %error,
                        "Failed to forward manual abort to request manager"
                    );
                    if has_queued && !self.handling.contains_key(subject_id) {
                        return self
                            .abort_queued_request(ctx, subject_id)
                            .await;
                    }
                    return Err(error);
                }
                Ok(())
            }
            Err(error)
                if has_queued && !self.handling.contains_key(subject_id) =>
            {
                debug!(
                    msg_type = "ManualAbort",
                    subject_id = %subject_id,
                    error = %error,
                    "No live request manager; aborting queued request"
                );
                self.abort_queued_request(ctx, subject_id).await
            }
            Err(error) => Err(error),
        }
    }

    async fn purge_request_manager(
        &self,
        ctx: &mut ActorContext<Self>,
        subject_id: &DigestIdentifier,
    ) -> Result<(), ActorError> {
        let Some((hash, network)) = self.helpers.clone() else {
            return Err(ActorError::FunctionalCritical {
                description: "Request handler helpers are not initialized"
                    .to_string(),
            });
        };

        let governance_id = get_subject_data(ctx, subject_id)
            .await?
            .and_then(|data| data.get_governance_id());
        let request_manager_init = InitRequestManager {
            our_key: self.our_key.clone(),
            subject_id: subject_id.clone(),
            governance_id,
            helpers: (hash, network),
            // Stopped right after the purge: durability is irrelevant.
            durable: true,
        };

        let actor = match ctx
            .create_child(
                &subject_id.to_string(),
                RequestManager::initial(request_manager_init),
            )
            .await
        {
            Ok(actor) => actor,
            Err(ActorError::Exists { .. }) => {
                let actor = ctx
                    .get_child::<RequestManager>(&subject_id.to_string())
                    .await?;
                // A live manager may hold an in-flight request: abort
                // it first so tracking records the outcome instead of
                // freezing on the last state.
                if let Err(e) =
                    actor.tell(RequestManagerMessage::ManualAbort).await
                {
                    warn!(
                        msg_type = "Purge",
                        subject_id = %subject_id,
                        error = %e,
                        "Failed to abort in-flight request before purge"
                    );
                }
                actor
            }
            Err(err) => return Err(err),
        };

        actor.ask(RequestManagerMessage::PurgeStorage).await?;
        actor.ask_stop().await?;

        Ok(())
    }
}

#[derive(Debug, Clone)]
pub enum RequestHandlerMessage {
    NewRequest {
        request: Arc<Signed<EventRequest>>,
    },
    RequestInManager,
    RequestInManagerSubjectId {
        subject_id: DigestIdentifier,
    },
    ChangeApprovalState {
        subject_id: DigestIdentifier,
        state: ApprovalStateRes,
        expected_request_id: String,
        expected_version: u64,
        expected_issued_at: u64,
    },
    GetApproval {
        subject_id: DigestIdentifier,
        state: Option<ApprovalState>,
    },
    GetAllApprovals {
        state: Option<ApprovalState>,
    },
    /// A manager in its terminal state received a manual abort: the
    /// subject-level abort belongs to the request waiting in the queue.
    AbortQueued {
        subject_id: DigestIdentifier,
    },
    PopQueue {
        subject_id: DigestIdentifier,
    },
    /// Drive an already-admitted queue after a child-name collision
    /// or an idle arrival. Carries no payload: the work is durable
    /// in `in_queue`, this is only a signal. Payload-carrying
    /// retries accepted before persisting, so they are gone.
    PromoteQueue {
        subject_id: DigestIdentifier,
        attempts_left: usize,
    },
    EndHandling {
        subject_id: DigestIdentifier,
    },
    PurgeSubject {
        subject_id: DigestIdentifier,
    },
    AbortRequest {
        subject_id: DigestIdentifier,
    },
}

impl Message for RequestHandlerMessage {}

#[derive(Debug, Clone)]
pub enum RequestHandlerResponse {
    RequestInManager(RequestsInManager),
    RequestInManagerSubjectId(RequestsInManagerSubject),
    Ok(RequestData),
    Response(String),
    Approval(Option<StoredApproval>),
    Approvals(Vec<StoredApproval>),
    None,
}

impl Response for RequestHandlerResponse {}

#[derive(
    Debug, Clone, Serialize, Deserialize, BorshDeserialize, BorshSerialize,
)]
pub enum RequestHandlerEvent {
    EventToQueue {
        subject_id: DigestIdentifier,
        event: Arc<Signed<EventRequest>>,
        request_id: DigestIdentifier,
    },
    Invalid {
        subject_id: DigestIdentifier,
    },
    FinishHandling {
        subject_id: DigestIdentifier,
    },
    PurgeSubject {
        subject_id: DigestIdentifier,
    },
    EventToHandling {
        subject_id: DigestIdentifier,
        request_id: DigestIdentifier,
    },
}

impl Event for RequestHandlerEvent {}

#[async_trait]
impl Actor for RequestHandler {
    type Event = RequestHandlerEvent;
    type Message = RequestHandlerMessage;
    type Response = RequestHandlerResponse;
    type SinkEvent = ();
    type ChildError = ActorError;
    type ChildFault = ActorError;

    fn get_span(_id: &str, parent_span: Option<Span>) -> tracing::Span {
        parent_span.map_or_else(
            || info_span!("RequestHandler"),
            |parent_span| info_span!(parent: parent_span, "RequestHandler"),
        )
    }

    async fn pre_start(
        &mut self,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), ActorError> {
        if let Err(e) = self.init_store("request", None, false, ctx).await {
            error!(
                msg_type = "PreStart",
                error = %e,
                "Failed to initialize store during pre_start"
            );
            return Err(e);
        }

        let Some(config) = ctx.system().get_helper::<ConfigHelper>("config")
        else {
            error!(
                msg_type = "PreStart",
                helper = "config",
                "Config helper not found during pre_start"
            );
            return Err(ActorError::Helper {
                name: "config".to_owned(),
                reason: "Not found".to_string(),
            });
        };

        if !config.safe_mode {
            let Some(ext_db): Option<Arc<ExternalDB>> =
                ctx.system().get_helper("ext_db")
            else {
                error!(
                    msg_type = "PreStart",
                    helper = "ext_db",
                    "External database helper not found"
                );
                return Err(ActorError::Helper {
                    name: "ext_db".to_string(),
                    reason: "Not found".to_string(),
                });
            };

            let tracking = match ctx
                .create_child(
                    "tracking",
                    RequestTracking::new(config.tracking_size),
                )
                .await
            {
                Ok(actor) => actor,
                Err(e) => {
                    error!(
                        msg_type = "PreStart",
                        error = %e,
                        "Failed to create tracking child during pre_start"
                    );
                    return Err(e);
                }
            };

            let sink = tracking.register_sink("internal", None)?;
            sink.add("ext_db", ext_db.get_request_tracking())?;
        }

        let Some((hash, network)) = self.helpers.clone() else {
            let e = " Can not obtain helpers".to_string();
            error!(
                msg_type = "PreStart",
                error = %e,
                "Failed to obtain helpers during pre_start"
            );
            ctx.system().crash_system();
            return Err(ActorError::FunctionalCritical { description: e });
        };

        if config.safe_mode {
            return Ok(());
        }

        // Deferred resume: each rehydrated in-flight request
        // re-drives once its own governance reconciled, never
        // mid-reconcile. Governance ids resolve from node state like
        // the live path; unknown targets proceed ungated. Queued
        // requests without handling (lost PopQueue between
        // FinishHandling and EventToHandling) resume the same way:
        // the first queued element is activated here instead of
        // waiting for a volatile message that never arrives.
        for (subject_id, request_id) in self.handling.clone() {
            let subject_data = get_subject_data(ctx, &subject_id).await?;
            let governance_id = subject_data
                .as_ref()
                .and_then(|data| data.get_governance_id());
            // Same durability rule as the live path: governance
            // requests resume fully persistent, tracker requests
            // resume from their two checkpoints. Unknown targets
            // proceed ungated and durable, like today.
            let durable = subject_data
                .as_ref()
                .is_none_or(|data| data.get_schema_id().is_gov());
            if let Some(governance_id) = &governance_id
                && let Err(e) = wait_governance_ready(ctx, governance_id).await
            {
                error!(
                    "Request handler pre_start timed out waiting for governance readiness"
                );
                return Err(e);
            }
            let request_manager_init = InitRequestManager {
                our_key: self.our_key.clone(),
                subject_id: subject_id.clone(),
                governance_id,
                helpers: (hash, network.clone()),
                durable,
            };

            let request_manager_actor = match ctx
                .create_child(
                    &subject_id.to_string(),
                    RequestManager::initial(request_manager_init),
                )
                .await
            {
                Ok(actor) => actor,
                Err(e) => {
                    error!(
                        msg_type = "PreStart",
                        subject_id = %subject_id,
                        error = %e,
                        "Failed to create request manager child during pre_start"
                    );
                    return Err(e);
                }
            };

            if let Err(e) = request_manager_actor
                .tell(RequestManagerMessage::Run {
                    request_id: request_id.clone(),
                })
                .await
            {
                error!(
                    msg_type = "PreStart",
                    subject_id = %subject_id,
                    request_id = %request_id,
                    error = %e,
                    "Failed to send Run message to request manager during pre_start"
                );
                return Err(e);
            }
        }

        // Orphan queues: handling is gone but in_queue is not empty
        // (EndHandling persisted, PopQueue never ran). Without this,
        // the queue sits forever: boot only rebuilds managers for
        // handling, and new arrivals queue behind the dead front.
        // Each activation below is the same durable transition as the
        // live PopQueue (intake ask, then EventToHandling), so a cut
        // in the middle simply replays on the next boot.
        let orphan_subjects: Vec<DigestIdentifier> = self
            .in_queue
            .keys()
            .filter(|subject_id| !self.handling.contains_key(*subject_id))
            .cloned()
            .collect();
        for subject_id in orphan_subjects {
            while !self.handling.contains_key(&subject_id) {
                let Some((event, request_id)) = self
                    .in_queue
                    .get(&subject_id)
                    .and_then(|queue| queue.front().cloned())
                else {
                    break;
                };
                let subject_data = get_subject_data(ctx, &subject_id).await?;
                let governance_id = subject_data
                    .as_ref()
                    .and_then(|data| data.get_governance_id());
                let durable = subject_data
                    .as_ref()
                    .is_none_or(|data| data.get_schema_id().is_gov());
                if let Some(governance_id) = &governance_id
                    && let Err(e) =
                        wait_governance_ready(ctx, governance_id).await
                {
                    error!(
                        "Request handler pre_start timed out waiting for governance readiness"
                    );
                    return Err(e);
                }
                let is_gov = match Self::check_in_queue(
                    ctx,
                    &event,
                    (*self.our_key).clone(),
                )
                .await
                {
                    Ok(is_gov) => is_gov,
                    Err(e) => {
                        // Same invalid-front handling as live PopQueue,
                        // minus the volatile message: pre_start already
                        // drives the queue, so pop here and retry the
                        // next front inline.
                        if let Some(metrics) = try_core_metrics() {
                            metrics.observe_request_invalid();
                        }
                        self.on_event(
                            RequestHandlerEvent::Invalid {
                                subject_id: subject_id.clone(),
                            },
                            ctx,
                        )
                        .await;
                        send_to_tracking(
                            ctx,
                            RequestTrackingMessage::UpdateState {
                                request_id: request_id.clone(),
                                state: RequestState::Invalid {
                                    error: e.to_string(),
                                    sn: None,
                                    subject_id: subject_id.to_string(),
                                    who: self.our_key.to_string(),
                                },
                            },
                        )
                        .await?;
                        continue;
                    }
                };
                let request_manager_init = InitRequestManager {
                    our_key: self.our_key.clone(),
                    subject_id: subject_id.clone(),
                    governance_id,
                    helpers: (hash, network.clone()),
                    durable,
                };
                match ctx
                    .create_child(
                        &subject_id.to_string(),
                        RequestManager::initial(request_manager_init),
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(e) => {
                        error!(
                            msg_type = "PreStart",
                            subject_id = %subject_id,
                            error = %e,
                            "Failed to create request manager child for orphan queue during pre_start"
                        );
                        return Err(e);
                    }
                }
                if let Err(e) = self
                    .in_queue_to_handling(ctx, event, &request_id, is_gov)
                    .await
                {
                    error!(
                        msg_type = "PreStart",
                        subject_id = %subject_id,
                        request_id = %request_id,
                        error = %e,
                        "Failed to activate orphan queue during pre_start"
                    );
                    return Err(e);
                }
            }
        }

        Ok(())
    }
}

#[async_trait]
impl Handler<Self> for RequestHandler {
    async fn handle_message(
        &mut self,
        _: ActorPath,
        msg: RequestHandlerMessage,
        ctx: &mut ave_actors::ActorContext<Self>,
    ) -> Result<RequestHandlerResponse, ActorError> {
        match msg {
            RequestHandlerMessage::RequestInManagerSubjectId { subject_id } => {
                let handling =
                    self.handling.get(&subject_id).map(|x| x.to_string());
                let in_queue = self.in_queue.get(&subject_id).map(|x| {
                    x.iter().map(|x| x.1.to_string()).collect::<Vec<String>>()
                });

                Ok(RequestHandlerResponse::RequestInManagerSubjectId(
                    RequestsInManagerSubject { handling, in_queue },
                ))
            }
            RequestHandlerMessage::RequestInManager => Ok(
                RequestHandlerResponse::RequestInManager(RequestsInManager {
                    handling: self
                        .handling
                        .iter()
                        .map(|x| (x.0.to_string(), x.1.to_string()))
                        .collect(),
                    in_queue: self
                        .in_queue
                        .iter()
                        .map(|x| {
                            (
                                x.0.to_string(),
                                x.1.iter()
                                    .map(|x| x.1.to_string())
                                    .collect::<Vec<String>>(),
                            )
                        })
                        .collect(),
                }),
            ),
            RequestHandlerMessage::AbortRequest { subject_id } => {
                self.manual_abort_request(ctx, &subject_id).await?;
                Ok(RequestHandlerResponse::None)
            }
            RequestHandlerMessage::AbortQueued { subject_id } => {
                if self
                    .in_queue
                    .get(&subject_id)
                    .is_some_and(|queue| !queue.is_empty())
                {
                    self.abort_queued_request(ctx, &subject_id).await?;
                } else if let Some(active_id) =
                    self.handling.get(&subject_id).cloned()
                    && !Self::request_is_terminal(ctx, &active_id)
                        .await
                        .unwrap_or(false)
                    && let Ok(actor) = ctx
                        .get_child::<RequestManager>(&subject_id.to_string())
                        .await
                {
                    // The queued request was promoted before this notice
                    // reached the handler: forward the still-pending abort
                    // to the now-active manager.
                    actor.tell(RequestManagerMessage::ManualAbort).await?;
                }
                Ok(RequestHandlerResponse::None)
            }
            RequestHandlerMessage::PurgeSubject { subject_id } => {
                self.purge_request_manager(ctx, &subject_id).await?;
                self.on_event(
                    RequestHandlerEvent::PurgeSubject {
                        subject_id: subject_id.clone(),
                    },
                    ctx,
                )
                .await;
                Ok(RequestHandlerResponse::None)
            }
            RequestHandlerMessage::ChangeApprovalState {
                subject_id,
                state,
                expected_request_id,
                expected_version,
                expected_issued_at,
            } => {
                let voted = Self::change_approval(
                    ctx,
                    &subject_id,
                    state.clone(),
                    expected_request_id,
                    expected_version,
                    expected_issued_at,
                )
                .await
                .map_err(|e| {
                    error!(
                        error = %e,
                        "ChangeApprovalState failed"
                    );
                    ActorError::from(e)
                })?;

                Ok(RequestHandlerResponse::Response(format!(
                    "The approval request {} (version {}) for subject {} has changed to {}",
                    voted.request_id, voted.version, subject_id, state
                )))
            }
            RequestHandlerMessage::GetApproval { subject_id, state } => {
                let res = Self::get_approval(ctx, &subject_id, state.clone())
                    .await
                    .map_err(ActorError::from)?;

                Ok(RequestHandlerResponse::Approval(res))
            }
            RequestHandlerMessage::GetAllApprovals { state } => {
                let res = Self::get_all_approvals(ctx, state.clone())
                    .await
                    .map_err(|e| {
                        error!(
                            error = %e,
                            "GetAllApprovals failed"
                        );
                        e
                    })?;

                Ok(RequestHandlerResponse::Approvals(res))
            }
            RequestHandlerMessage::NewRequest { request } => {
                // Cheap payload gate before expensive signature check.
                if let EventRequest::Fact(fact) = request.content()
                    && let Err(reason) = fact.payload.validate()
                {
                    let err = RequestHandlerError::InvalidFactPayload(reason);
                    warn!(
                        msg_type = "NewRequest",
                        error = %err,
                        "Fact payload exceeds limits"
                    );
                    return Err(ActorError::from(err));
                }
                if let Err(e) = request.verify() {
                    let err = RequestHandlerError::SignatureVerification(
                        e.to_string(),
                    );
                    warn!(
                        msg_type = "NewRequest",
                        error = %err,
                        "Request signature verification failed"
                    );
                    return Err(ActorError::from(err));
                };

                let Some((hash, ..)) = self.helpers.clone() else {
                    let err = RequestHandlerError::HelpersNotInitialized;
                    error!(
                        msg_type = "NewRequest",
                        error = %err,
                        "Helpers not initialized"
                    );
                    return Err(crash_system(ctx, ActorError::from(err)).await);
                };

                // Round 1: the two intake reads only need the
                // request itself — ask together.
                let subject_data = match tokio::try_join!(
                    async {
                        Self::check_owner_new_owner(ctx, request.content())
                            .await
                            .map_err(|e| {
                                error!(
                                    msg_type = "NewRequest",
                                    error = %e,
                                    "Owner or new owner check failed"
                                );
                                ActorError::from(e)
                            })
                    },
                    async {
                        Self::build_subject_data(ctx, request.content())
                            .await
                            .map_err(|e| {
                                error!(
                                    msg_type = "NewRequest",
                                    error = %e,
                                    "Failed to build subject data"
                                );
                                ActorError::from(e)
                            })
                    },
                ) {
                    Ok(((), subject_data)) => subject_data,
                    Err(e) => return Err(e),
                };
                let event_request_type =
                    EventRequestType::from(request.content());
                let signer = request.signature().signer.clone();
                let governance_id = subject_data.get_governance_id();
                let governance_subject_id = governance_id
                    .clone()
                    .unwrap_or_else(|| request.content().get_subject_id());
                let is_gov = subject_data.get_schema_id().is_gov();

                if !subject_data.get_active() {
                    let subject_id = request.content().get_subject_id();
                    warn!(
                        msg_type = "NewRequest",
                        subject_id = %subject_id,
                        "Subject is not active"
                    );
                    return Err(ActorError::from(
                        RequestHandlerError::SubjectNotActive(
                            subject_id.to_string(),
                        ),
                    ));
                }

                if let Err(e) =
                    Self::check_event_request(request.content(), is_gov)
                {
                    warn!(
                        msg_type = "NewRequest",
                        error = %e,
                        "Event request validation failed"
                    );
                    return Err(ActorError::from(e));
                }

                // Round 2: the remaining checks only read shared
                // state — ask together. Each logs its own failure
                // like the sequential code did.
                tokio::try_join!(
                    async {
                        Self::check_tracker_ledger_full(
                            ctx,
                            request.content(),
                            &subject_data,
                        )
                        .await
                        .map_err(|e| {
                            error!(
                                msg_type = "NewRequest",
                                error = %e,
                                "Tracker full ledger check failed"
                            );
                            ActorError::from(e)
                        })
                    },
                    async {
                        Self::check_fact_viewpoints(
                            ctx,
                            request.content(),
                            &subject_data,
                        )
                        .await
                        .map_err(|e| {
                            error!(
                                msg_type = "NewRequest",
                                error = %e,
                                "Fact viewpoints validation failed"
                            );
                            ActorError::from(e)
                        })
                    },
                    async {
                        Self::check_signer_authorization(
                            ctx,
                            (*self.our_key).clone(),
                            signer.clone(),
                            &governance_subject_id,
                            &event_request_type,
                            subject_data.clone(),
                        )
                        .await
                        .map_err(|e| {
                            error!(
                                msg_type = "NewRequest",
                                governance_id = %governance_subject_id,
                                error = %e,
                                "Signature check failed"
                            );
                            e
                        })
                    },
                    async {
                        Self::check_creation(
                            ctx,
                            subject_data.clone(),
                            &event_request_type,
                            signer.clone(),
                        )
                        .await
                        .map_err(|e| {
                            error!(
                                msg_type = "NewRequest",
                                error = %e,
                                "Creation check failed"
                            );
                            e
                        })
                    },
                )?;

                let (request_id, subject_id) =
                    match Self::build_request_id_subject_id(hash, &request) {
                        Ok(ids) => ids,
                        Err(e) => {
                            error!(
                                msg_type = "NewRequest",
                                error = %e,
                                "Failed to build request ID and subject ID"
                            );
                            return Err(ActorError::from(e));
                        }
                    };

                if let Err(e) = self
                    .handle_queue_request(
                        ctx,
                        QueueRequest {
                            request,
                            request_id: request_id.clone(),
                            subject_id: subject_id.clone(),
                            is_gov,
                            governance_id,
                            attempts_left: MAX_CHILD_CREATE_ATTEMPTS,
                        },
                    )
                    .await
                {
                    error!(
                        msg_type = "NewRequest",
                        request_id = %request_id,
                        subject_id = %subject_id,
                        error = %e,
                        "Failed to handle queue request"
                    );
                    return Err(e);
                }

                Ok(RequestHandlerResponse::Ok(RequestData {
                    request_id,
                    subject_id,
                }))
            }
            RequestHandlerMessage::PromoteQueue {
                subject_id,
                attempts_left,
            } => {
                if let Err(e) = self
                    .promote_admitted_queue(ctx, &subject_id, attempts_left)
                    .await
                {
                    error!(
                        msg_type = "PromoteQueue",
                        subject_id = %subject_id,
                        error = %e,
                        "Failed to promote admitted queue"
                    );
                    return Err(e);
                }

                Ok(RequestHandlerResponse::None)
            }
            RequestHandlerMessage::PopQueue { subject_id } => {
                let (event, request_id) = if let Some(events) =
                    self.in_queue.get(&subject_id)
                {
                    if let Some((event, request_id)) = events.front() {
                        (event.clone(), request_id.clone())
                    } else {
                        if let Err(e) = Self::end_child(ctx, &subject_id).await
                        {
                            error!(
                                msg_type = "PopQueue",
                                subject_id = %subject_id,
                                error = %e,
                                "Failed to end child actor when queue is empty"
                            );
                            ctx.system().crash_system();
                            return Err(e);
                        }
                        return Ok(RequestHandlerResponse::None);
                    }
                } else {
                    if let Err(e) = Self::end_child(ctx, &subject_id).await {
                        error!(
                            msg_type = "PopQueue",
                            subject_id = %subject_id,
                            error = %e,
                            "Failed to end child actor when no events available"
                        );
                        ctx.system().crash_system();
                        return Err(e);
                    }
                    return Ok(RequestHandlerResponse::None);
                };

                let is_gov = match Self::check_in_queue(
                    ctx,
                    &event,
                    (*self.our_key).clone(),
                )
                .await
                {
                    Ok(is_gov) => is_gov,
                    Err(e) => {
                        if let Err(e) = self
                            .error_queue_handling(
                                ctx,
                                e.to_string(),
                                &subject_id,
                                &request_id,
                            )
                            .await
                        {
                            error!(
                                msg_type = "PopQueue",
                                subject_id = %subject_id,
                                request_id = %request_id,
                                error = %e,
                                "Failed to handle queue error"
                            );
                            ctx.system().crash_system();
                            return Err(e);
                        };

                        return Ok(RequestHandlerResponse::None);
                    }
                };

                if let Err(e) = self
                    .in_queue_to_handling(ctx, event, &request_id, is_gov)
                    .await
                {
                    error!(
                        msg_type = "PopQueue",
                        request_id = %request_id,
                        error = %e,
                        "Failed to transition from queue to handling"
                    );
                    ctx.system().crash_system();
                    return Err(e);
                }

                Ok(RequestHandlerResponse::None)
            }
            RequestHandlerMessage::EndHandling { subject_id } => {
                self.on_event(
                    RequestHandlerEvent::FinishHandling {
                        subject_id: subject_id.clone(),
                    },
                    ctx,
                )
                .await;

                if let Err(e) = Self::queued_event(ctx, &subject_id).await {
                    error!(
                        msg_type = "EndHandling",
                        subject_id = %subject_id,
                        error = %e,
                        "Failed to enqueue next event"
                    );
                    ctx.system().crash_system();
                    return Err(e);
                }

                Ok(RequestHandlerResponse::None)
            }
        }
    }

    async fn on_event(
        &mut self,
        event: RequestHandlerEvent,
        ctx: &mut ActorContext<Self>,
    ) {
        if let Err(e) = self.persist(event, ctx).await {
            error!(
                error = %e,
                "Failed to persist event"
            );
            ctx.system().crash_system();
        };
    }
}

#[async_trait]
impl Storable for RequestHandler {}

#[async_trait]
impl PersistentActor for RequestHandler {
    type InitParams = (Arc<PublicKey>, (HashAlgorithm, Arc<NetworkSender>));
    type State = Self;

    /// Pruned event log: only the latest snapshot plus pending
    /// events touch disk. History nobody replays is deleted with
    /// every snapshot instead of accumulating forever.
    fn prune_events_on_snapshot() -> bool {
        true
    }

    /// Wide snapshot cadence: each snapshot rewrites the whole queue
    /// maps (up to 1024 full payloads per subject), so snapshotting
    /// every 100 events would re-write gigabytes per cycle. Recovery
    /// replays at most this many events, bounded and fast.
    fn snapshot_every() -> Option<u64> {
        Some(500)
    }

    fn create_initial(params: Self::InitParams) -> Self {
        Self {
            our_key: params.0,
            helpers: Some(params.1),
            handling: HashMap::new(),
            in_queue: HashMap::new(),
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
            RequestHandlerEvent::EventToQueue {
                subject_id,
                event,
                request_id,
            } => {
                inner
                    .in_queue
                    .entry(subject_id.clone())
                    .or_default()
                    .push_back((event.clone(), request_id.clone()));
            }
            RequestHandlerEvent::Invalid { subject_id } => {
                if let Some(vec) = inner.in_queue.get_mut(subject_id) {
                    vec.pop_front();
                    if vec.is_empty() {
                        inner.in_queue.remove(subject_id);
                    }
                }
            }
            RequestHandlerEvent::EventToHandling {
                subject_id,
                request_id,
            } => {
                inner
                    .handling
                    .insert(subject_id.clone(), request_id.clone());
                if let Some(vec) = inner.in_queue.get_mut(subject_id) {
                    vec.pop_front();
                    if vec.is_empty() {
                        inner.in_queue.remove(subject_id);
                    }
                }
            }
            RequestHandlerEvent::FinishHandling { subject_id } => {
                inner.handling.remove(subject_id);
            }
            RequestHandlerEvent::PurgeSubject { subject_id } => {
                inner.handling.remove(subject_id);
                inner.in_queue.remove(subject_id);
            }
        };

        Ok(state)
    }

    fn state(&self) -> Arc<Self::State> {
        Arc::new(self.clone())
    }

    fn set_state(&mut self, state: Arc<Self::State>) {
        let state = &*state;
        self.in_queue.clone_from(&state.in_queue);
        self.handling.clone_from(&state.handling);
    }
}
