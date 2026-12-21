//! # Validation module.
//!
use crate::{
    governance::{model::Quorum, role_register::RoleDataRegister},
    helpers::network::service::NetworkSender,
    metrics::try_core_metrics,
    model::{
        common::{
            abort_req, crash_system, send_reboot_to_req, take_hedge_spares,
            take_random_signers, take_seeded_signers,
        },
        event::{ValidationData, ValidationMetadata},
    },
    request::manager::{RebootType, RequestManager, RequestManagerMessage},
    validation::{
        coordinator::{ValiCoordinator, ValiCoordinatorMessage},
        response::ResponseSummary,
        worker::{
            CurrentRequestRoles, CurrentWorkerRoles, ValiWorker,
            ValiWorkerMessage,
        },
    },
};
use ave_actors::{
    Actor, ActorContext, ActorError, ActorPath, Handler, Message,
    NotPersistentActor,
};

use async_trait::async_trait;
use ave_common::{
    ValueWrapper,
    identity::{
        CryptoError, DigestIdentifier, HashAlgorithm, PublicKey, Signature,
        Signed, hash_borsh,
    },
    request::EventRequest,
};

use request::{ActualProtocols, ValidationReq};
use response::ValidationRes;
use tracing::{Span, debug, error, info_span, warn};

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

pub mod coordinator;
pub mod request;
pub mod response;
pub mod schema;
pub mod worker;

/// One named check and its detail for the report.
#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct Validation {
    our_key: Arc<PublicKey>,
    // Quorum
    quorum: Quorum,
    // Actual responses
    validators_signatures: Vec<Signature>,

    validators_response: Vec<ValidationMetadata>,

    validators_quantity: u32,

    /// Abort votes by signer (reason attached for the abort detail
    /// only — tally is by outcome-kind, never by reason string). An
    /// abort wins only at quorum; below it the aborter is already out
    /// of the round (dropped by `check_validator` like `Unavailable`)
    /// and replaced from the pool.
    aborts: Vec<(PublicKey, String)>,

    request: Signed<ValidationReq>,

    hash: HashAlgorithm,

    network: Arc<NetworkSender>,

    request_id: DigestIdentifier,

    version: u64,

    validation_request_hash: DigestIdentifier,

    /// The round is closed (result, reboot or abort already sent): late
    /// responses are ignored. Responses only matter until the quorum
    /// closes or the validator list runs out.
    closed: bool,

    current_validators: HashSet<PublicKey>,

    pending_validators: HashSet<PublicKey>,

    init_state: Option<ValueWrapper>,

    current_request_roles: CurrentRequestRoles,

    /// Full validation role set of the governance, captured in `Create`:
    /// the local validator worker needs it to verify the
    /// validator-signed timeout attestations inside the approval
    /// evidence carried by the request.
    validation_roles: RoleDataRegister,

    /// Hash of the approval evidence carried by the request, present
    /// when the request went through the approval phase: the final
    /// response of every validator must attest exactly this hash.
    approval_data_hash: Option<DigestIdentifier>,
}

impl Validation {
    fn observe_event(result: &'static str) {
        if let Some(metrics) = try_core_metrics() {
            metrics.observe_protocol_event("validation", result);
        }
    }

    pub fn new(
        our_key: Arc<PublicKey>,
        request: Signed<ValidationReq>,
        init_state: Option<ValueWrapper>,
        current_request_roles: CurrentRequestRoles,
        quorum: Quorum,
        hash: HashAlgorithm,
        network: Arc<NetworkSender>,
    ) -> Self {
        Self {
            our_key,
            quorum,
            init_state,
            validators_response: vec![],
            validators_signatures: vec![],
            validators_quantity: 0,
            aborts: vec![],
            request,
            hash,
            network,
            request_id: DigestIdentifier::default(),
            version: 0,
            validation_request_hash: DigestIdentifier::default(),
            closed: false,
            current_validators: HashSet::new(),
            pending_validators: HashSet::new(),
            current_request_roles,
            validation_roles: RoleDataRegister {
                workers: HashSet::new(),
                quorum: Quorum::default(),
            },
            approval_data_hash: None,
        }
    }

    fn check_validator(&mut self, validator: PublicKey) -> bool {
        self.current_validators.remove(&validator)
    }

    /// True when the request targets the governance itself (as
    /// opposed to a tracker subject): abort votes on governance
    /// requests fire immediately (fork prevention), while tracker
    /// requests tally aborts to quorum.
    fn request_is_governance(request: &Signed<ValidationReq>) -> bool {
        match request.content() {
            ValidationReq::Create { event_request, .. } => {
                matches!(
                    event_request.content(),
                    EventRequest::Create(create)
                        if create.schema_id.is_gov()
                )
            }
            ValidationReq::Event { metadata, .. } => {
                metadata.subject_id == metadata.governance_id
            }
        }
    }

    /// Validators still expected to answer.
    fn awaiting_count(&self) -> usize {
        self.current_validators.len()
    }

    async fn create_validators(
        &self,
        ctx: &mut ActorContext<Self>,
        signer: PublicKey,
    ) -> Result<(), ActorError> {
        if signer != *self.our_key {
            let child = ctx
                .create_child(
                    &format!("{}", signer),
                    ValiCoordinator::new(
                        signer.clone(),
                        self.request_id.to_string(),
                        self.version,
                        self.network.clone(),
                    ),
                )
                .await?;

            if let Err(e) = child
                .tell(ValiCoordinatorMessage::NetworkValidation {
                    validation_req: Box::new(self.request.clone()),
                    node_key: signer.clone(),
                })
                .await
            {
                warn!(
                    msg_type = "Supervise",
                    signer = %signer,
                    error = %e,
                    "Failed to dispatch to validation coordinator, stopping orphan"
                );
                if let Err(stop_err) = child.ask_stop().await {
                    warn!(
                        msg_type = "Supervise",
                        signer = %signer,
                        error = %stop_err,
                        "Failed to stop orphan validation coordinator"
                    );
                }
                return Err(e);
            }
        } else {
            let child = ctx
                .create_child(
                    &format!("{}", signer),
                    ValiWorker {
                        node_key: (*self.our_key).clone(),
                        our_key: self.our_key.clone(),
                        init_state: self.init_state.clone(),
                        governance_id: self
                            .request
                            .content()
                            .get_governance_id()
                            .map_err(|e| ActorError::Functional {
                                description: e,
                            })?,
                        gov_version: self.request.content().get_gov_version(),
                        sn: self.request.content().get_sn(),
                        hash: self.hash,
                        network: self.network.clone(),
                        current_roles: CurrentWorkerRoles {
                            evaluation: self
                                .current_request_roles
                                .evaluation
                                .clone(),
                            compilation: self
                                .current_request_roles
                                .compilation
                                .clone(),
                            approval: self
                                .current_request_roles
                                .approval
                                .clone(),
                            validation: self.validation_roles.clone(),
                        },
                        stop: true,
                        pending: None,
                        approvals: HashMap::new(),
                    },
                )
                .await?;

            if let Err(e) = child
                .tell(ValiWorkerMessage::LocalValidation {
                    validation_req: Box::new(self.request.clone()),
                    request_id: self.request_id.to_string(),
                    version: self.version,
                })
                .await
            {
                warn!(
                    msg_type = "Supervise",
                    signer = %signer,
                    error = %e,
                    "Failed to dispatch to local validator, stopping orphan"
                );
                if let Err(stop_err) = child.ask_stop().await {
                    warn!(
                        msg_type = "Supervise",
                        signer = %signer,
                        error = %stop_err,
                        "Failed to stop orphan local validator"
                    );
                }
                return Err(e);
            }
        }

        Ok(())
    }

    async fn send_validation_to_req(
        &self,
        ctx: &ActorContext<Self>,
        response: ValidationData,
    ) -> Result<(), ActorError> {
        let req_actor = ctx.get_parent::<RequestManager>().await?;

        // The approval evidence travels inside the request itself,
        // already closed by the approval phase.
        let approval_data = match self.request.content() {
            ValidationReq::Event {
                actual_protocols, ..
            } => match actual_protocols.as_ref() {
                ActualProtocols::EvalApprove { approval_data, .. }
                | ActualProtocols::CompileEvalApprove {
                    approval_data, ..
                } => Some(approval_data.clone()),
                _ => None,
            },
            ValidationReq::Create { .. } => None,
        };

        req_actor
            .tell(RequestManagerMessage::ValidationRes {
                request_id: self.request_id.clone(),
                val_req: Box::new(self.request.content().clone()),
                val_res: response,
                approval_data,
            })
            .await?;

        Ok(())
    }

    fn create_vali_req_hash(&self) -> Result<DigestIdentifier, CryptoError> {
        hash_borsh(&*self.hash.hasher(), &self.request)
    }

    fn check_responses(&self) -> ResponseSummary {
        let res_set: HashSet<ValidationMetadata> =
            HashSet::from_iter(self.validators_response.iter().cloned());

        if res_set.len() == 1 {
            ResponseSummary::Ok
        } else {
            ResponseSummary::Reboot
        }
    }

    fn build_validation_data(&self) -> ValidationData {
        ValidationData {
            validation_req_signature: self.request.signature().clone(),
            validation_req_hash: self.validation_request_hash.clone(),
            validators_signatures: self.validators_signatures.clone(),
            validation_metadata: self.validators_response[0].clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ValidationMessage {
    Create {
        request_id: DigestIdentifier,
        version: u64,
        signers: HashSet<PublicKey>,
    },
    Response {
        validation_res: Box<ValidationRes>,
        sender: PublicKey,
        signature: Option<Signature>,
    },
}

impl Message for ValidationMessage {}

impl NotPersistentActor for Validation {}

#[async_trait]
impl Actor for Validation {
    type Event = ();
    type Message = ValidationMessage;
    type Response = ();
    type SinkEvent = ();
    type ChildError = ActorError;
    type ChildFault = ActorError;

    fn get_span(_id: &str, parent_span: Option<Span>) -> tracing::Span {
        parent_span.map_or_else(
            || info_span!("Validation"),
            |parent_span| info_span!(parent: parent_span, "Validation"),
        )
    }
}

#[async_trait]
impl Handler<Self> for Validation {
    async fn handle_message(
        &mut self,
        _: ActorPath,
        msg: ValidationMessage,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), ActorError> {
        match msg {
            ValidationMessage::Create {
                request_id,
                version,
                signers,
            } => {
                let vali_req_hash = match self.create_vali_req_hash() {
                    Ok(digest) => digest,
                    Err(e) => {
                        error!(
                            msg_type = "Create",
                            error = %e,
                            "Failed to create validation request hash"
                        );
                        return Err(crash_system(
                            ctx,
                            ActorError::FunctionalCritical {
                                description: format!(
                                    "Cannot create validation request hash: {}",
                                    e
                                ),
                            },
                        )
                        .await);
                    }
                };

                self.validation_request_hash = vali_req_hash;
                self.validators_quantity = signers.len() as u32;
                self.validation_roles = RoleDataRegister {
                    workers: signers.iter().cloned().collect(),
                    quorum: self.quorum.clone(),
                };
                self.request_id = request_id.clone();
                self.version = version;

                let validators_quantity = self.quorum.get_signers(
                    self.validators_quantity,
                    signers.len() as u32,
                );

                let (mut current_vali, pending_vali) = take_seeded_signers(
                    signers,
                    validators_quantity as usize,
                    &self.validation_request_hash,
                );
                // Hedging spares, like evaluators: extra validators up
                // front instead of timeout plus replenish on failure.
                let (spares, rest) = take_hedge_spares(
                    pending_vali,
                    validators_quantity as usize,
                );
                current_vali.extend(spares);
                self.current_validators.clone_from(&current_vali);
                self.pending_validators.clone_from(&rest);

                for signer in current_vali.clone() {
                    if let Err(e) =
                        self.create_validators(ctx, signer.clone()).await
                    {
                        error!(
                            msg_type = "Create",
                            error = %e,
                            signer = %signer,
                            "Failed to create validator"
                        );
                        // Drop the failed signer so the round can
                        // exhaust itself instead of hanging forever
                        // waiting for a response that will never come.
                        self.current_validators.remove(&signer);
                    }
                }

                if self.current_validators.is_empty() {
                    let governance_id =
                        match self.request.content().get_governance_id() {
                            Ok(governance_id) => governance_id,
                            Err(e) => {
                                error!(
                                    msg_type = "Create",
                                    error = %e,
                                    "Failed to get governance id"
                                );
                                return Err(crash_system(
                                    ctx,
                                    ActorError::FunctionalCritical {
                                        description: format!(
                                            "Cannot get governance id: {}",
                                            e
                                        ),
                                    },
                                )
                                .await);
                            }
                        };

                    if let Err(e) = send_reboot_to_req(
                        ctx,
                        request_id.clone(),
                        governance_id,
                        RebootType::TimeOut,
                    )
                    .await
                    {
                        error!(
                            msg_type = "Create",
                            error = %e,
                            "Failed to send reboot to request actor"
                        );
                        return Err(crash_system(ctx, e).await);
                    }
                    Self::observe_event("reboot");
                    self.closed = true;
                    return Ok(());
                }

                // Requests that went through the approval phase carry
                // the closed approval evidence: the final response of
                // every validator must attest exactly its hash.
                self.approval_data_hash = match self.request.content() {
                    ValidationReq::Event {
                        actual_protocols, ..
                    } => match actual_protocols.as_ref() {
                        ActualProtocols::EvalApprove {
                            approval_data, ..
                        }
                        | ActualProtocols::CompileEvalApprove {
                            approval_data,
                            ..
                        } => {
                            let hash =
                                hash_borsh(&*self.hash.hasher(), approval_data);
                            match hash {
                                Ok(hash) => Some(hash),
                                Err(e) => {
                                    error!(
                                        msg_type = "Create",
                                        error = %e,
                                        "Failed to hash approval data"
                                    );
                                    return Err(crash_system(
                                        ctx,
                                        ActorError::FunctionalCritical {
                                            description: format!(
                                                "Cannot hash approval data: {}",
                                                e
                                            ),
                                        },
                                    )
                                    .await);
                                }
                            }
                        }
                        _ => None,
                    },
                    ValidationReq::Create { .. } => None,
                };

                debug!(
                    msg_type = "Create",
                    request_id = %request_id,
                    version = version,
                    validators_count = current_vali.len(),
                    "Validation created and validators initialized"
                );
            }
            ValidationMessage::Response {
                validation_res,
                sender,
                signature,
            } => {
                if !self.closed {
                    if self.check_validator(sender.clone()) {
                        match *validation_res {
                            ValidationRes::Create {
                                vali_req_hash,
                                subject_metadata,
                            } => {
                                match (
                                    signature,
                                    vali_req_hash
                                        == self.validation_request_hash,
                                ) {
                                    (Some(signature), true) => {
                                        self.validators_response.push(
                                            ValidationMetadata::Metadata(
                                                subject_metadata,
                                            ),
                                        );
                                        self.validators_signatures
                                            .push(signature);
                                    }
                                    (signed, _) => {
                                        warn!(
                                            msg_type = "Response",
                                            sender = %sender,
                                            signed = signed.is_some(),
                                            expected_hash = %self.validation_request_hash,
                                            received_hash = %vali_req_hash,
                                            "Rejected validation create response"
                                        );
                                    }
                                }
                            }
                            ValidationRes::Response {
                                vali_req_hash,
                                modified_metadata_without_propierties_hash,
                                propierties_hash,
                                event_request_hash,
                                viewpoints_hash,
                                approval_data_hash,
                            } => {
                                // The final response must attest exactly
                                // the approval evidence carried by the
                                // request (and none when the request did
                                // not go through the approval phase).
                                let approval_hash_matches = approval_data_hash
                                    == self.approval_data_hash;

                                match (
                                    signature,
                                    vali_req_hash
                                        == self.validation_request_hash,
                                    approval_hash_matches,
                                ) {
                                    (Some(signature), true, true) => {
                                        self.validators_response.push(
                                            ValidationMetadata::ModifiedHash {
                                                modified_metadata_without_propierties_hash,
                                                propierties_hash,
                                                event_request_hash,
                                                viewpoints_hash,
                                            },
                                        );
                                        self.validators_signatures
                                            .push(signature);
                                    }
                                    (
                                        signed,
                                        req_hash_matches,
                                        approval_matches,
                                    ) => {
                                        warn!(
                                            msg_type = "Response",
                                            sender = %sender,
                                            signed = signed.is_some(),
                                            req_hash_matches = req_hash_matches,
                                            approval_hash_matches = approval_matches,
                                            "Rejected validation response"
                                        );
                                    }
                                }
                            }
                            ValidationRes::TimeOut => {
                                Self::observe_event("timeout");
                            }
                            ValidationRes::Unavailable => {
                                Self::observe_event("unavailable");
                            }
                            ValidationRes::Abort(error) => {
                                Self::observe_event("abort");
                                // Governance requests abort at the first
                                // vote (stale governance intent must die,
                                // not reboot-loop); tracker requests
                                // tally below.
                                if Self::request_is_governance(&self.request) {
                                    if let Err(e) = abort_req(
                                        ctx,
                                        self.request_id.clone(),
                                        sender.clone(),
                                        error,
                                        self.request.content().get_sn(),
                                    )
                                    .await
                                    {
                                        error!(
                                            msg_type = "Response",
                                            error = %e,
                                            sender = %sender,
                                            "Failed to abort request"
                                        );
                                        return Err(crash_system(ctx, e).await);
                                    }

                                    self.closed = true;

                                    return Ok(());
                                }
                                self.aborts
                                    .push((sender.clone(), error.clone()));
                                if self.quorum.check_quorum(
                                    self.validators_quantity,
                                    self.aborts.len() as u32,
                                ) {
                                    if let Err(e) = abort_req(
                                        ctx,
                                        self.request_id.clone(),
                                        sender.clone(),
                                        error,
                                        self.request.content().get_sn(),
                                    )
                                    .await
                                    {
                                        error!(
                                            msg_type = "Response",
                                            error = %e,
                                            sender = %sender,
                                            "Failed to abort request"
                                        );
                                        return Err(crash_system(ctx, e).await);
                                    }

                                    self.closed = true;

                                    return Ok(());
                                }
                                // Below quorum: the aborter is already out
                                // of the round — fall through so the
                                // remaining set still resolves, replaces
                                // and times out exactly like any other
                                // non-response.
                            }
                            ValidationRes::Reboot => {
                                Self::observe_event("reboot");
                                if let Err(e) = send_reboot_to_req(
                                    ctx,
                                    self.request_id.clone(),
                                    self.request
                                        .content()
                                        .get_governance_id()
                                        .map_err(|e| {
                                            ActorError::Functional {
                                                description: e,
                                            }
                                        })?,
                                    RebootType::Normal,
                                )
                                .await
                                {
                                    error!(
                                        msg_type = "Response",
                                        error = %e,
                                        "Failed to send reboot to request actor"
                                    );
                                    return Err(crash_system(ctx, e).await);
                                }

                                self.closed = true;

                                return Ok(());
                            }
                        };

                        if self.quorum.check_quorum(
                            self.validators_quantity,
                            self.validators_response.len() as u32,
                        ) {
                            let summary = self.check_responses();
                            if matches!(summary, ResponseSummary::Reboot)
                                && let Err(e) = send_reboot_to_req(
                                    ctx,
                                    self.request_id.clone(),
                                    self.request
                                        .content()
                                        .get_governance_id()
                                        .map_err(|e| {
                                            ActorError::Functional {
                                                description: e,
                                            }
                                        })?,
                                    RebootType::Diff,
                                )
                                .await
                            {
                                error!(
                                    msg_type = "Response",
                                    error = %e,
                                    "Failed to send reboot to request actor"
                                );
                                return Err(crash_system(ctx, e).await);
                            }
                            if matches!(summary, ResponseSummary::Reboot) {
                                Self::observe_event("reboot");
                                self.closed = true;
                                return Ok(());
                            }

                            let validation_data = self.build_validation_data();

                            if let Err(e) = self
                                .send_validation_to_req(ctx, validation_data)
                                .await
                            {
                                error!(
                                    msg_type = "Response",
                                    error = %e,
                                    "Failed to send validation to request actor"
                                );
                                return Err(crash_system(ctx, e).await);
                            };

                            self.closed = true;

                            if !matches!(summary, ResponseSummary::Reboot) {
                                Self::observe_event("success");
                            }

                            debug!(
                                msg_type = "Response",
                                request_id = %self.request_id,
                                version = self.version,
                                "Validation completed and sent to request"
                            );
                        } else if self.awaiting_count() == 0
                            && !self.pending_validators.is_empty()
                        {
                            let validators_quantity = self.quorum.get_signers(
                                self.validators_quantity,
                                self.pending_validators.len() as u32,
                            );

                            let (curren_vali, pending_vali) =
                                take_random_signers(
                                    self.pending_validators.clone(),
                                    validators_quantity as usize,
                                );
                            self.current_validators.clone_from(&curren_vali);
                            self.pending_validators.clone_from(&pending_vali);

                            for signer in curren_vali.clone() {
                                if let Err(e) = self
                                    .create_validators(ctx, signer.clone())
                                    .await
                                {
                                    error!(
                                        msg_type = "Response",
                                        error = %e,
                                        signer = %signer,
                                        "Failed to create validator from pending pool"
                                    );
                                    // Drop the failed signer so the
                                    // round can exhaust itself instead
                                    // of hanging forever.
                                    self.current_validators.remove(&signer);
                                }
                            }

                            if self.current_validators.is_empty() {
                                let governance_id = match self
                                    .request
                                    .content()
                                    .get_governance_id()
                                {
                                    Ok(governance_id) => governance_id,
                                    Err(e) => {
                                        error!(
                                            msg_type = "Response",
                                            error = %e,
                                            "Failed to get governance id"
                                        );
                                        return Err(crash_system(
                                            ctx,
                                            ActorError::FunctionalCritical {
                                                description: format!(
                                                    "Cannot get governance id: {}",
                                                    e
                                                ),
                                            },
                                        )
                                        .await);
                                    }
                                };

                                if let Err(e) = send_reboot_to_req(
                                    ctx,
                                    self.request_id.clone(),
                                    governance_id,
                                    RebootType::TimeOut,
                                )
                                .await
                                {
                                    error!(
                                        msg_type = "Response",
                                        error = %e,
                                        "Failed to send reboot to request actor"
                                    );
                                    return Err(crash_system(ctx, e).await);
                                }
                                Self::observe_event("reboot");
                                self.closed = true;
                            }

                            debug!(
                                msg_type = "Response",
                                new_validators = curren_vali.len(),
                                "Created additional validators from pending pool"
                            );
                        } else if self.awaiting_count() == 0
                            && let Err(e) = send_reboot_to_req(
                                ctx,
                                self.request_id.clone(),
                                self.request
                                    .content()
                                    .get_governance_id()
                                    .map_err(|e| ActorError::Functional {
                                        description: e,
                                    })?,
                                RebootType::TimeOut,
                            )
                            .await
                        {
                            error!(
                                msg_type = "Response",
                                error = %e,
                                "Failed to send reboot to request actor"
                            );
                            return Err(crash_system(ctx, e).await);
                        } else if self.awaiting_count() == 0 {
                            Self::observe_event("reboot");
                            self.closed = true;
                        }
                    } else {
                        warn!(
                            msg_type = "Response",
                            sender = %sender,
                            "Response from unexpected sender"
                        );
                    }
                }
            }
        };
        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use core::panic;
    use std::{sync::Arc, time::Duration};
    use tempfile::TempDir;
    use test_log::test;

    use ave_actors::{ActorPath, ActorRef, PersistentActor, SystemRef};
    use ave_common::{
        Namespace, SchemaType,
        identity::{
            DigestIdentifier, HashAlgorithm, KeyPair, keys::Ed25519Signer,
        },
        request::{CreateRequest, EOLRequest},
        response::RequestEventDB,
    };
    use tokio::sync::mpsc;

    use crate::{
        EventRequest, NetworkMessage, Node, NodeMessage, NodeResponse, Signed,
        evaluation::tests::wait_request,
        governance::{
            Governance, GovernanceMessage, GovernanceResponse,
            data::GovernanceData,
        },
        helpers::{
            db::{ExternalDB, ReadStore},
            network::service::NetworkSender,
        },
        model::common::node::SignTypesNode,
        node::InitParamsNode,
        request::{
            RequestHandler, RequestHandlerMessage, RequestHandlerResponse,
            tracking::RequestTracking,
        },
        system::tests::create_system,
    };
    use ave_network::CommandHelper as NetworkCommandHelper;

    async fn get_subject_state(
        db: &Arc<ExternalDB>,
        subject_id: &DigestIdentifier,
        expected_sn: u64,
    ) -> ave_common::response::SubjectDB {
        let started = tokio::time::Instant::now();
        loop {
            match db.get_subject_state(&subject_id.to_string()).await {
                Ok(state) if state.sn >= expected_sn => return state,
                Ok(_) | Err(_)
                    if started.elapsed() < Duration::from_secs(30) =>
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Ok(state) => {
                    panic!(
                        "subject state not updated in time for {}: expected sn >= {}, got {}",
                        subject_id, expected_sn, state.sn
                    );
                }
                Err(error) => {
                    panic!(
                        "subject state not available in time for {}: {}",
                        subject_id, error
                    );
                }
            }
        }
    }

    async fn get_event_sn(
        db: &Arc<ExternalDB>,
        subject_id: &DigestIdentifier,
        sn: u64,
    ) -> ave_common::response::LedgerDB {
        let started = tokio::time::Instant::now();
        loop {
            match db.get_event_sn(&subject_id.to_string(), sn).await {
                Ok(event) => return event,
                Err(_) if started.elapsed() < Duration::from_secs(30) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => {
                    panic!(
                        "event {} for {} not available in time: {}",
                        sn, subject_id, error
                    );
                }
            }
        }
    }

    fn spawn_dummy_network(
        mut receiver: mpsc::Receiver<NetworkCommandHelper<NetworkMessage>>,
    ) {
        tokio::spawn(async move { while receiver.recv().await.is_some() {} });
    }

    pub async fn create_gov() -> (
        SystemRef,
        ActorRef<Node>,
        ActorRef<RequestHandler>,
        Arc<ExternalDB>,
        ActorRef<Governance>,
        ActorRef<RequestTracking>,
        DigestIdentifier,
        Vec<TempDir>,
        ave_common::identity::PublicKey,
    ) {
        let node_keys = KeyPair::Ed25519(Ed25519Signer::generate().unwrap());
        let (system, .., _dirs) = create_system().await;

        let (command_sender, command_receiver) = mpsc::channel(10);
        spawn_dummy_network(command_receiver);
        #[cfg(feature = "test")]
        let network = Arc::new(NetworkSender::new(
            command_sender.clone(),
            Arc::new(std::sync::Mutex::new(
                crate::helpers::network::test_faults::TestFaultRegistry::new(
                    command_sender,
                ),
            )),
        ));
        #[cfg(not(feature = "test"))]
        let network = Arc::new(NetworkSender::new(command_sender));

        system.add_helper("network", network.clone());

        let public_key = Arc::new(node_keys.public_key());
        let node_actor = system
            .create_root_actor(
                "node",
                Node::initial(InitParamsNode {
                    key_pair: node_keys.clone(),
                    public_key: public_key.clone(),
                    hash: HashAlgorithm::Blake3,
                    is_service: true,
                    only_clear_events: false,
                    ledger_batch_size: 100,
                }),
            )
            .await
            .unwrap();

        let request_actor = system
            .create_root_actor(
                "request",
                RequestHandler::initial((
                    public_key.clone(),
                    (HashAlgorithm::Blake3, network),
                )),
            )
            .await
            .unwrap();

        let ext_db = system.get_helper::<Arc<ExternalDB>>("ext_db").unwrap();

        let create_req = EventRequest::Create(CreateRequest {
            name: Some("Name".to_string()),
            description: Some("Description".to_string()),
            governance_id: DigestIdentifier::default(),
            schema_id: SchemaType::Governance,
            namespace: Namespace::new(),
        });

        let response = node_actor
            .ask(NodeMessage::SignRequest(Box::new(
                SignTypesNode::EventRequest(create_req.clone()),
            )))
            .await
            .unwrap();
        let NodeResponse::SignRequest(signature) = response else {
            panic!("Invalid Response")
        };

        let signed_event_req = Signed::from_parts(create_req, signature);

        let RequestHandlerResponse::Ok(response) = request_actor
            .ask(RequestHandlerMessage::NewRequest {
                request: Arc::new(signed_event_req.clone()),
            })
            .await
            .unwrap()
        else {
            panic!("Invalid response")
        };

        let owned_subj = response.subject_id;

        let tracking = system
            .get_actor::<RequestTracking>(&ActorPath::from(
                "/user/request/tracking",
            ))
            .await
            .unwrap();

        wait_request(&tracking, response.request_id).await;

        let subject_actor: ActorRef<Governance> = system
            .get_actor(&ActorPath::from(format!(
                "/user/node/subject_manager/{}",
                owned_subj
            )))
            .await
            .unwrap();

        let GovernanceResponse::Metadata(metadata) = subject_actor
            .ask(GovernanceMessage::GetMetadata)
            .await
            .unwrap()
        else {
            panic!("Invalid response")
        };
        let subject_data = get_subject_state(&ext_db, &owned_subj, 0).await;
        let event = get_event_sn(&ext_db, &owned_subj, 0).await;

        let RequestEventDB::Create {
            name,
            description,
            schema_id,
            namespace,
        } = event.event
        else {
            panic!()
        };

        assert_eq!(metadata.name, name);
        assert_eq!(metadata.name, subject_data.name);
        assert_eq!(metadata.name.unwrap(), "Name");

        assert_eq!(metadata.description, description);
        assert_eq!(metadata.description, subject_data.description);
        assert_eq!(metadata.description.unwrap(), "Description");

        assert_eq!(metadata.subject_id.to_string(), event.subject_id);
        assert_eq!(metadata.subject_id.to_string(), subject_data.subject_id);
        assert_eq!(metadata.subject_id, owned_subj);

        assert_eq!(
            metadata.governance_id.to_string(),
            subject_data.governance_id
        );
        assert_eq!(metadata.governance_id, owned_subj);

        assert_eq!(
            metadata.genesis_gov_version,
            subject_data.genesis_gov_version
        );
        assert_eq!(metadata.genesis_gov_version, 0);

        assert_eq!(metadata.schema_id.to_string(), schema_id);
        assert_eq!(
            metadata.schema_id.to_string(),
            subject_data.schema_id.to_string()
        );
        assert_eq!(metadata.schema_id, SchemaType::Governance);

        assert_eq!(metadata.namespace.to_string(), namespace);
        assert_eq!(
            metadata.namespace.to_string(),
            subject_data.namespace.to_string()
        );
        assert_eq!(metadata.namespace, Namespace::new());

        assert!(subject_data.new_owner.is_none());
        assert!(metadata.new_owner.is_none());

        assert_eq!(metadata.sn, event.sn);
        assert_eq!(metadata.sn, subject_data.sn);
        assert_eq!(metadata.sn, 0);

        assert!(subject_data.active);
        assert!(metadata.active);

        assert_eq!(metadata.properties.0, subject_data.properties);
        let gov = GovernanceData::try_from(metadata.properties).unwrap();
        assert_eq!(gov.version, 0);

        assert!(!gov.members.is_empty());
        assert!(gov.roles_schema.is_empty());
        assert!(gov.schemas.is_empty());
        assert!(gov.policies_schema.is_empty());

        (
            system,
            node_actor,
            request_actor,
            ext_db,
            subject_actor,
            tracking,
            metadata.subject_id,
            _dirs,
            (*public_key).clone(),
        )
    }

    #[test(tokio::test)]
    async fn test_create_gov() {
        let _ = create_gov().await;
    }

    #[test(tokio::test)]
    async fn test_eol_gov() {
        let (
            _system,
            node_actor,
            request_actor,
            db,
            subject_actor,
            tracking,
            subject_id,
            _dirs,
            _node_key,
        ) = create_gov().await;

        let eol_reques = EventRequest::EOL(EOLRequest {
            subject_id: subject_id.clone(),
        });

        let response = node_actor
            .ask(NodeMessage::SignRequest(Box::new(
                SignTypesNode::EventRequest(eol_reques.clone()),
            )))
            .await
            .unwrap();
        let NodeResponse::SignRequest(signature) = response else {
            panic!("Invalid Response")
        };

        let signed_event_req = Signed::from_parts(eol_reques, signature);

        let RequestHandlerResponse::Ok(response) = request_actor
            .ask(RequestHandlerMessage::NewRequest {
                request: Arc::new(signed_event_req.clone()),
            })
            .await
            .unwrap()
        else {
            panic!("Invalid response")
        };

        wait_request(&tracking, response.request_id).await;

        let GovernanceResponse::Metadata(metadata) = subject_actor
            .ask(GovernanceMessage::GetMetadata)
            .await
            .unwrap()
        else {
            panic!("Invalid response")
        };

        let subject_data = get_subject_state(&db, &subject_id, 1).await;
        let event = get_event_sn(&db, &subject_id, 1).await;

        let RequestEventDB::EOL = event.event else {
            panic!()
        };

        assert_eq!(metadata.name, subject_data.name);
        assert_eq!(metadata.name.unwrap(), "Name");

        assert_eq!(metadata.description, subject_data.description);
        assert_eq!(metadata.description.unwrap(), "Description");

        assert_eq!(metadata.subject_id.to_string(), event.subject_id);
        assert_eq!(metadata.subject_id.to_string(), subject_data.subject_id);
        assert_eq!(metadata.subject_id, subject_id);

        assert_eq!(
            metadata.governance_id.to_string(),
            subject_data.governance_id
        );
        assert_eq!(metadata.governance_id, subject_id);

        assert_eq!(
            metadata.genesis_gov_version,
            subject_data.genesis_gov_version
        );
        assert_eq!(metadata.genesis_gov_version, 0);

        assert_eq!(
            metadata.schema_id.to_string(),
            subject_data.schema_id.to_string()
        );
        assert_eq!(metadata.schema_id, SchemaType::Governance);

        assert_eq!(
            metadata.namespace.to_string(),
            subject_data.namespace.to_string()
        );
        assert_eq!(metadata.namespace, Namespace::new());

        assert!(subject_data.new_owner.is_none());
        assert!(metadata.new_owner.is_none());

        assert_eq!(metadata.sn, event.sn);
        assert_eq!(metadata.sn, subject_data.sn);
        assert_eq!(metadata.sn, 1);

        assert!(!subject_data.active);
        assert!(!metadata.active);

        assert_eq!(metadata.properties.0, subject_data.properties);
        let gov = GovernanceData::try_from(metadata.properties).unwrap();
        assert_eq!(gov.version, 1);

        assert!(!gov.members.is_empty());
        assert!(gov.roles_schema.is_empty());
        assert!(gov.schemas.is_empty());
        assert!(gov.policies_schema.is_empty());

        if request_actor
            .ask(RequestHandlerMessage::NewRequest {
                request: Arc::new(signed_event_req.clone()),
            })
            .await
            .is_ok()
        {
            panic!("Invalid response")
        }
    }
}
