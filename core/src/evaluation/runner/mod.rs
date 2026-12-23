#[cfg(any(test, feature = "test"))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use async_trait::async_trait;
use ave_actors::{
    Actor, ActorContext, ActorError, ActorPath, Handler, Message,
    NotPersistentActor, Response,
};
use ave_common::{
    Namespace, SchemaType, ValueWrapper, identity::PublicKey,
    schematype::ReservedWords,
};
use ave_contract_sdk::runtime::{
    CompiledModule, ContractRuntime, ExecutionFlags, ExecutionResult,
    ExecutionStats, RuntimeError,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::RwLock;
use tracing::{Span, debug, error, info_span};
use types::RunnerResult;

use crate::{
    evaluation::runner::{error::RunnerError, types::EvaluateInfo},
    governance::{
        data::GovernanceData,
        events::{
            GovernanceEvent, MemberEvent, PoliciesEvent, RolesEvent,
            SchemasEvent, gov_policie_change_is_empty,
            gov_role_event_check_data, gov_role_event_is_empty,
            governance_event_is_empty, member_event_is_empty,
            policies_event_is_empty, roles_event_is_empty,
            schema_change_is_empty, schema_id_policie_is_empty,
            schema_id_role_check_data, schema_id_role_is_empty,
            schema_policie_change_is_empty, schemas_event_is_empty,
            tracker_schemas_role_event_check_data,
            tracker_schemas_role_event_is_empty,
        },
        model::{CreatorWitness, RoleCreator, Schema},
    },
};

type AddRemoveChangeSchema = (
    HashSet<SchemaType>,
    HashSet<SchemaType>,
    HashSet<SchemaType>,
);

pub mod error;
pub mod types;

/// Test-only wall-timeout override (default 60 s, same as prod).
/// Module-level so both `Runner` and tests share it; prod never
/// reads it (prod path uses `EXECUTION_WALL_TIMEOUT`).
#[cfg(any(test, feature = "test"))]
fn test_wall_timeout_ms() -> &'static AtomicU64 {
    use std::sync::OnceLock;
    static CELL: OnceLock<AtomicU64> = OnceLock::new();
    CELL.get_or_init(|| AtomicU64::new(60_000))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Runner;

impl Runner {
    fn adapt_creator_witnesses_to_schema_viewpoints(
        governance: &mut GovernanceData,
        schema_id: &SchemaType,
        schema_viewpoints: &BTreeSet<String>,
    ) {
        let Some(roles_schema) = governance.roles_schema.get_mut(schema_id)
        else {
            return;
        };

        roles_schema.creator = roles_schema
            .creator
            .iter()
            .map(|creator| {
                let mut creator = creator.clone();
                creator.witnesses = creator
                    .witnesses
                    .iter()
                    .map(|witness| {
                        if witness.viewpoints.is_empty()
                            || witness.viewpoints.contains(
                                &ReservedWords::AllViewpoints.to_string(),
                            )
                        {
                            witness.clone()
                        } else {
                            CreatorWitness {
                                name: witness.name.clone(),
                                viewpoints: witness
                                    .viewpoints
                                    .intersection(schema_viewpoints)
                                    .cloned()
                                    .collect(),
                            }
                        }
                    })
                    .collect();
                creator
            })
            .collect::<BTreeSet<RoleCreator>>();
    }

    async fn execute_contract(
        ctx: &ActorContext<Self>,
        data: &EvaluateInfo,
        is_owner: bool,
    ) -> Result<RunnerResult, RunnerError> {
        match data {
            EvaluateInfo::GovFact { payload, state } => {
                Self::execute_fact_gov(state.clone(), payload).await
            }
            EvaluateInfo::GovTransfer { new_owner, state } => {
                Self::execute_transfer_gov(state, new_owner)
            }
            EvaluateInfo::GovConfirm {
                new_owner,
                old_owner_name,
                state,
            } => Self::execute_confirm_gov(
                state.clone(),
                old_owner_name.clone(),
                new_owner,
            ),
            EvaluateInfo::TrackerSchemasFact {
                contract,
                init_state,
                state,
                payload,
                has_current_state,
            } => {
                Self::execute_fact_not_gov(
                    ctx,
                    state,
                    init_state,
                    payload,
                    contract,
                    is_owner,
                    *has_current_state,
                )
                .await
            }
            EvaluateInfo::TrackerSchemasTransfer {
                new_owner,
                old_owner,
                namespace,
                schema_id,
                members,
                creators,
            } => Self::execute_transfer_not_gov(
                members,
                creators,
                new_owner,
                old_owner,
                namespace.clone(),
                schema_id,
            ),
        }
    }

    /// Offline entry points for the off-chain tool: pure logic over
    /// caller-supplied data, no actor context needed.
    pub fn execute_transfer_not_gov_offline(
        members: &BTreeSet<PublicKey>,
        creators: &BTreeMap<PublicKey, BTreeSet<Namespace>>,
        new_owner: &PublicKey,
        old_owner: &PublicKey,
        namespace: Namespace,
        schema_id: &SchemaType,
    ) -> Result<RunnerResult, RunnerError> {
        Self::execute_transfer_not_gov(
            members, creators, new_owner, old_owner, namespace, schema_id,
        )
    }

    fn execute_transfer_not_gov(
        members: &BTreeSet<PublicKey>,
        creators: &BTreeMap<PublicKey, BTreeSet<Namespace>>,
        new_owner: &PublicKey,
        old_owner: &PublicKey,
        namespace: Namespace,
        schema_id: &SchemaType,
    ) -> Result<RunnerResult, RunnerError> {
        if new_owner.is_empty() {
            return Err(RunnerError::InvalidEvent {
                location: "execute_transfer_not_gov",
                kind: error::InvalidEventKind::Empty {
                    what: "new owner PublicKey".to_owned(),
                },
            });
        }

        if new_owner == old_owner {
            return Err(RunnerError::InvalidEvent {
                location: "execute_transfer_not_gov",
                kind: error::InvalidEventKind::SameValue {
                    what: "new owner (same as current owner)".to_owned(),
                },
            });
        }

        if !members.contains(new_owner) {
            return Err(RunnerError::InvalidEvent {
                location: "execute_transfer_not_gov",
                kind: error::InvalidEventKind::NotMember {
                    who: format!("new owner {}", new_owner),
                },
            });
        }

        if !creators.get(new_owner).is_some_and(|namespaces| {
            // Exact match only: Creator grants cover exactly their
            // namespace (hierarchy is for serving roles). This mirrors
            // SubjectRegister enforcement, so a transfer that passes
            // evaluation can not die later in the register check.
            namespaces
                .iter()
                .any(|creator_namespace| creator_namespace == &namespace)
        }) {
            return Err(RunnerError::InvalidEvent {
                location: "execute_transfer_not_gov",
                kind: error::InvalidEventKind::MissingRole {
                    who: new_owner.to_string(),
                    role: "Creator".to_owned(),
                    context: format!(
                        "schema {} with namespace {}",
                        schema_id, namespace
                    ),
                },
            });
        }

        Ok(RunnerResult {
            approval_required: false,
            final_state: ValueWrapper(json!([])),
        })
    }

    /// Offline entry point for the off-chain tool (see above).
    pub fn execute_transfer_gov_offline(
        governance: &GovernanceData,
        new_owner: &PublicKey,
    ) -> Result<RunnerResult, RunnerError> {
        Self::execute_transfer_gov(governance, new_owner)
    }

    fn execute_transfer_gov(
        governance: &GovernanceData,
        new_owner: &PublicKey,
    ) -> Result<RunnerResult, RunnerError> {
        if new_owner.is_empty() {
            return Err(RunnerError::InvalidEvent {
                location: "execute_transfer_gov",
                kind: error::InvalidEventKind::Empty {
                    what: "new owner PublicKey".to_owned(),
                },
            });
        }

        let Some(owner_key) =
            governance.members.get(&ReservedWords::Owner.to_string())
        else {
            return Err(RunnerError::InvalidEvent {
                location: "execute_transfer_gov",
                kind: error::InvalidEventKind::NotFound {
                    what: "member".to_owned(),
                    id: ReservedWords::Owner.to_string(),
                },
            });
        };

        if owner_key == new_owner {
            return Err(RunnerError::InvalidEvent {
                location: "execute_transfer_gov",
                kind: error::InvalidEventKind::SameValue {
                    what: "new owner (same as current owner)".to_owned(),
                },
            });
        }

        if !governance.is_member(new_owner) {
            return Err(RunnerError::InvalidEvent {
                location: "execute_transfer_gov",
                kind: error::InvalidEventKind::NotMember {
                    who: format!("new owner {}", new_owner),
                },
            });
        }

        Ok(RunnerResult {
            approval_required: false,
            final_state: ValueWrapper(json!([])),
        })
    }

    /// Offline entry point for the off-chain tool (see above).
    pub fn execute_confirm_gov_offline(
        governance: GovernanceData,
        old_owner_name: Option<String>,
        new_owner: &PublicKey,
    ) -> Result<RunnerResult, RunnerError> {
        Self::execute_confirm_gov(governance, old_owner_name, new_owner)
    }

    fn execute_confirm_gov(
        mut governance: GovernanceData,
        old_owner_name: Option<String>,
        new_owner: &PublicKey,
    ) -> Result<RunnerResult, RunnerError> {
        if new_owner.is_empty() {
            return Err(RunnerError::InvalidEvent {
                location: "execute_confirm_gov",
                kind: error::InvalidEventKind::Empty {
                    what: "new owner PublicKey".to_owned(),
                },
            });
        }

        let Some(old_owner_key) = governance
            .members
            .get(&ReservedWords::Owner.to_string())
            .cloned()
        else {
            return Err(RunnerError::InvalidEvent {
                location: "execute_confirm_gov",
                kind: error::InvalidEventKind::NotFound {
                    what: "member".to_owned(),
                    id: ReservedWords::Owner.to_string(),
                },
            });
        };

        let Some(new_owner_member) = governance
            .members
            .iter()
            .find(|x| x.1 == new_owner)
            .map(|x| x.0)
            .cloned()
        else {
            return Err(RunnerError::InvalidEvent {
                location: "execute_confirm_gov",
                kind: error::InvalidEventKind::NotMember {
                    who: format!("new owner {}", new_owner),
                },
            });
        };

        governance
            .members
            .insert(ReservedWords::Owner.to_string(), new_owner.clone());
        governance.members.remove(&new_owner_member);

        governance.update_name_role(new_owner_member);

        if let Some(old_owner_name) = old_owner_name {
            if old_owner_name != old_owner_name.trim() {
                return Err(RunnerError::InvalidEvent {
                    location: "execute_confirm_gov",
                    kind: error::InvalidEventKind::InvalidValue {
                        field: "new name for old owner".to_owned(),
                        reason: "cannot have leading or trailing whitespace"
                            .to_owned(),
                    },
                });
            }

            if old_owner_name.is_empty() {
                return Err(RunnerError::InvalidEvent {
                    location: "execute_confirm_gov",
                    kind: error::InvalidEventKind::Empty {
                        what: "new name for old owner".to_owned(),
                    },
                });
            }

            if old_owner_name.len() > 100 {
                return Err(RunnerError::InvalidEvent {
                    location: "execute_confirm_gov",
                    kind: error::InvalidEventKind::InvalidSize {
                        field: "old owner new name".to_owned(),
                        actual: old_owner_name.len(),
                        max: 100,
                    },
                });
            }

            if old_owner_name == ReservedWords::Any.to_string()
                || old_owner_name == ReservedWords::Witnesses.to_string()
                || old_owner_name == ReservedWords::Owner.to_string()
            {
                return Err(RunnerError::InvalidEvent {
                    location: "execute_confirm_gov",
                    kind: error::InvalidEventKind::ReservedWord {
                        field: "old owner new name".to_owned(),
                        value: old_owner_name,
                    },
                });
            }

            if governance
                .members
                .insert(old_owner_name.clone(), old_owner_key)
                .is_some()
            {
                return Err(RunnerError::InvalidEvent {
                    location: "execute_confirm_gov",
                    kind: error::InvalidEventKind::AlreadyExists {
                        what: "member".to_owned(),
                        id: old_owner_name,
                    },
                });
            }

            governance.roles_gov.witness.insert(old_owner_name);
        }

        let mod_governance = governance.to_value_wrapper();

        Ok(RunnerResult {
            final_state: mod_governance,
            approval_required: false,
        })
    }

    /// Wall-clock ceiling for one contract execution: fuel bounds
    /// instructions, not wall time (bulk-memory ops cost ~1 fuel per
    /// call), so a pathological contract could pin its thread
    /// indefinitely. On expiry the node casts no verdict
    /// (`ResourceLimit` → `Unavailable`, replaced from the pool) —
    /// a slower machine must not call the request invalid.
    #[cfg(not(any(test, feature = "test")))]
    const EXECUTION_WALL_TIMEOUT: Duration = Duration::from_secs(60);

    #[cfg(any(test, feature = "test"))]
    #[allow(dead_code)]
    pub(crate) fn set_test_wall_timeout_for_tests(timeout: Duration) {
        test_wall_timeout_ms().store(
            u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }

    #[cfg(any(test, feature = "test"))]
    fn test_wall_timeout() -> Duration {
        Duration::from_millis(test_wall_timeout_ms().load(Ordering::SeqCst))
    }

    /// Runs the blocking wasmtime call off the async worker thread:
    /// one evaluation per one-shot worker already isolates requests
    /// from each other, but without this every in-flight execution
    /// still occupies a Tokio pool thread. Under `test` (or the
    /// `test` feature) it runs inline: those runtimes are
    /// single-threaded and `spawn_blocking` would panic there.
    async fn execute_bounded(
        runtime: Arc<ContractRuntime>,
        module: Arc<CompiledModule>,
        state: ValueWrapper,
        init_state: ValueWrapper,
        event: ValueWrapper,
        is_owner: bool,
        has_current_state: bool,
    ) -> Result<(ExecutionResult, ExecutionStats), RunnerError> {
        #[cfg(any(test, feature = "test"))]
        {
            return runtime
                .execute_with_deadline(
                    &module,
                    &state,
                    &init_state,
                    &event,
                    ExecutionFlags::new(is_owner, has_current_state),
                    Self::test_wall_timeout(),
                )
                .map_err(map_runtime_error_to_runner_error);
        }
        #[cfg(not(any(test, feature = "test")))]
        {
            // The guest carries its own wall-clock deadline (epoch trap):
            // the blocking call below always returns, so there is no
            // abandoned worker burning CPU after a timeout anymore.
            let handle = tokio::task::spawn_blocking(move || {
                runtime.execute_with_deadline(
                    &module,
                    &state,
                    &init_state,
                    &event,
                    ExecutionFlags::new(is_owner, has_current_state),
                    Self::EXECUTION_WALL_TIMEOUT,
                )
            });
            match handle.await {
                Ok(result) => result.map_err(map_runtime_error_to_runner_error),
                Err(join_error) => Err(RunnerError::ResourceLimit {
                    operation: "contract execution",
                    details: format!(
                        "blocking execution task failed: {join_error}"
                    ),
                }),
            }
        }
    }

    /// Offline fact execution: same core as the actor path, but the
    /// caller supplies runtime and module (the off-chain tool
    /// rebuilds both itself). No actor context needed.
    pub async fn execute_fact_offline(
        contract_runtime: Arc<ContractRuntime>,
        module: Arc<CompiledModule>,
        state: ValueWrapper,
        init_state: ValueWrapper,
        payload: ValueWrapper,
        is_owner: bool,
        has_current_state: bool,
    ) -> Result<RunnerResult, RunnerError> {
        let (result, _stats) = Self::execute_bounded(
            contract_runtime,
            module,
            state,
            init_state,
            payload,
            is_owner,
            has_current_state,
        )
        .await?;
        Self::map_fact_result(result)
    }

    fn map_fact_result(
        result: ExecutionResult,
    ) -> Result<RunnerResult, RunnerError> {
        if !result.success {
            return Err(RunnerError::ContractFailed {
                details: format!(
                    "Contract execution in running was not successful: {}",
                    result.error
                ),
            });
        }

        Ok(RunnerResult {
            approval_required: false,
            final_state: result.final_state,
        })
    }

    async fn execute_fact_not_gov(
        ctx: &ActorContext<Self>,
        state: &ValueWrapper,
        init_state: &ValueWrapper,
        payload: &ValueWrapper,
        contract_name: &str,
        is_owner: bool,
        has_current_state: bool,
    ) -> Result<RunnerResult, RunnerError> {
        let Some(contract_runtime) = ctx
            .system()
            .get_helper::<Arc<ContractRuntime>>("contract_runtime")
        else {
            return Err(RunnerError::MissingHelper {
                name: "contract_runtime",
            });
        };

        let Some(contracts) = ctx.system().get_helper::<Arc<
            RwLock<HashMap<String, Arc<CompiledModule>>>,
        >>("contracts") else {
            return Err(RunnerError::MissingHelper { name: "contracts" });
        };

        let module = {
            let Some(module) =
                contracts.read().await.get(contract_name).cloned()
            else {
                return Err(RunnerError::ContractNotFound {
                    name: contract_name.to_owned(),
                });
            };
            module
        };

        let (result, _stats) = Self::execute_bounded(
            contract_runtime,
            module,
            state.clone(),
            init_state.clone(),
            payload.clone(),
            is_owner,
            has_current_state,
        )
        .await?;

        Self::map_fact_result(result)
    }

    /// Offline governance-fact execution: pure logic over the
    /// pre-event governance state, no actor context needed. Used by
    /// the off-chain tool to reproduce the voted outcome.
    pub async fn execute_fact_gov_offline(
        governance: GovernanceData,
        event: ValueWrapper,
    ) -> Result<RunnerResult, RunnerError> {
        Self::execute_fact_gov(governance, &event).await
    }

    async fn execute_fact_gov(
        mut governance: GovernanceData,
        event: &ValueWrapper,
    ) -> Result<RunnerResult, RunnerError> {
        let event: GovernanceEvent = serde_json::from_value(event.0.clone())
            .map_err(|e| RunnerError::InvalidEvent {
                location: "execute_fact_gov",
                kind: error::InvalidEventKind::Other {
                    msg: format!(
                        "failed to deserialize GovernanceEvent: {}",
                        e
                    ),
                },
            })?;

        if governance_event_is_empty(&event) {
            return Err(RunnerError::InvalidEvent {
                location: "execute_fact_gov",
                kind: error::InvalidEventKind::Empty {
                    what: "GovernanceEvent".to_owned(),
                },
            });
        }

        if let Some(member_event) = event.members {
            let remove = Self::check_members(&member_event, &mut governance)?;
            if !remove.is_empty() {
                governance.remove_member_role(&remove);
            }
        }

        if let Some(schema_event) = event.schemas {
            let (add_schemas, remove_schemas, _) =
                Self::apply_schemas(&schema_event, &mut governance)?;
            governance.remove_schema(remove_schemas);
            governance.add_schema(add_schemas);
        }

        if let Some(roles_event) = event.roles {
            Self::check_roles(roles_event, &mut governance)?;
        }

        if let Some(policies_event) = event.policies {
            Self::check_policies(policies_event, &mut governance)?;
        }

        // Toolchain pin switch: one pin per version by construction.
        // Unknown pins and no-op switches never reach here (the intake
        // gate votes them `Error` first); this assignment only applies
        // a pin every evaluator already accepted.
        if let Some(pin) = event.toolchain {
            governance.toolchain = pin;
        }

        if !governance.check_basic_gov() {
            return Err(RunnerError::InvalidEvent {
                location: "execute_fact_gov",
                kind: error::InvalidEventKind::CannotModify {
                    what: "governance owner basic roles".to_owned(),
                    reason: "these roles are protected".to_owned(),
                },
            });
        }

        let mod_governance = governance.to_value_wrapper();

        Ok(RunnerResult {
            final_state: mod_governance,
            approval_required: true,
        })
    }

    fn check_policies(
        policies_event: PoliciesEvent,
        governance: &mut GovernanceData,
    ) -> Result<(), RunnerError> {
        if policies_event_is_empty(&policies_event) {
            return Err(RunnerError::InvalidEvent {
                location: "check_policies",
                kind: error::InvalidEventKind::Empty {
                    what: "PoliciesEvent".to_owned(),
                },
            });
        }

        if let Some(gov) = policies_event.governance {
            if gov_policie_change_is_empty(&gov.change) {
                return Err(RunnerError::InvalidEvent {
                    location: "check_policies",
                    kind: error::InvalidEventKind::Empty {
                        what: "GovPolicieEvent change".to_owned(),
                    },
                });
            }

            let mut new_policies = governance.policies_gov.clone();

            if let Some(approve) = gov.change.approve {
                approve.check_values().map_err(|e| {
                    RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::InvalidQuorum {
                            context: "governance approve policy".to_owned(),
                            details: e,
                        },
                    }
                })?;
                if approve == new_policies.approve {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::SameValue {
                            what: "governance approve policy".to_owned(),
                        },
                    });
                }
                new_policies.approve = approve;
            }

            if let Some(evaluate) = gov.change.evaluate {
                evaluate.check_values().map_err(|e| {
                    RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::InvalidQuorum {
                            context: "governance evaluate policy".to_owned(),
                            details: e,
                        },
                    }
                })?;
                if evaluate == new_policies.evaluate {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::SameValue {
                            what: "governance evaluate policy".to_owned(),
                        },
                    });
                }
                new_policies.evaluate = evaluate;
            }

            if let Some(validate) = gov.change.validate {
                validate.check_values().map_err(|e| {
                    RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::InvalidQuorum {
                            context: "governance validate policy".to_owned(),
                            details: e,
                        },
                    }
                })?;
                if validate == new_policies.validate {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::SameValue {
                            what: "governance validate policy".to_owned(),
                        },
                    });
                }
                new_policies.validate = validate;
            }

            if let Some(compile) = gov.change.compile {
                compile.check_values().map_err(|e| {
                    RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::InvalidQuorum {
                            context: "governance compile policy".to_owned(),
                            details: e,
                        },
                    }
                })?;
                if compile == new_policies.compile {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::SameValue {
                            what: "governance compile policy".to_owned(),
                        },
                    });
                }
                new_policies.compile = compile;
            }

            governance.policies_gov = new_policies;
        }

        if let Some(schemas) = policies_event.schema {
            if schemas.is_empty() {
                return Err(RunnerError::InvalidEvent {
                    location: "check_policies",
                    kind: error::InvalidEventKind::Empty {
                        what: "SchemaIdPolicie vec".to_owned(),
                    },
                });
            }

            let mut new_policies = governance.policies_schema.clone();
            let mut seen_schema_ids: HashSet<SchemaType> = HashSet::new();

            for schema in schemas {
                if !seen_schema_ids.insert(schema.schema_id.clone()) {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::Duplicate {
                            what: "schema".to_owned(),
                            id: schema.schema_id.to_string(),
                        },
                    });
                }

                if schema_id_policie_is_empty(&schema) {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::Empty {
                            what: "SchemaIdPolicie".to_owned(),
                        },
                    });
                }

                let Some(policies_schema) =
                    new_policies.get_mut(&schema.schema_id)
                else {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::NotSchema {
                            id: schema.schema_id.to_string(),
                        },
                    });
                };

                if schema_policie_change_is_empty(&schema.change) {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_policies",
                        kind: error::InvalidEventKind::Empty {
                            what: "SchemaIdPolicie change".to_owned(),
                        },
                    });
                }

                if let Some(evaluate) = schema.change.evaluate {
                    evaluate.check_values().map_err(|e| {
                        RunnerError::InvalidEvent {
                            location: "check_policies",
                            kind: error::InvalidEventKind::InvalidQuorum {
                                context: format!(
                                    "schema {} evaluate policy",
                                    schema.schema_id
                                ),
                                details: e,
                            },
                        }
                    })?;
                    if evaluate == policies_schema.evaluate {
                        return Err(RunnerError::InvalidEvent {
                            location: "check_policies",
                            kind: error::InvalidEventKind::SameValue {
                                what: format!(
                                    "schema {} evaluate policy",
                                    schema.schema_id
                                ),
                            },
                        });
                    }
                    policies_schema.evaluate = evaluate;
                }

                if let Some(validate) = schema.change.validate {
                    validate.check_values().map_err(|e| {
                        RunnerError::InvalidEvent {
                            location: "check_policies",
                            kind: error::InvalidEventKind::InvalidQuorum {
                                context: format!(
                                    "schema {} validate policy",
                                    schema.schema_id
                                ),
                                details: e,
                            },
                        }
                    })?;
                    if validate == policies_schema.validate {
                        return Err(RunnerError::InvalidEvent {
                            location: "check_policies",
                            kind: error::InvalidEventKind::SameValue {
                                what: format!(
                                    "schema {} validate policy",
                                    schema.schema_id
                                ),
                            },
                        });
                    }
                    policies_schema.validate = validate;
                }
            }

            governance.policies_schema = new_policies;
        }

        Ok(())
    }

    fn check_roles(
        roles_event: RolesEvent,
        governance: &mut GovernanceData,
    ) -> Result<(), RunnerError> {
        if roles_event_is_empty(&roles_event) {
            return Err(RunnerError::InvalidEvent {
                location: "check_roles",
                kind: error::InvalidEventKind::Empty {
                    what: "RolesEvent".to_owned(),
                },
            });
        }

        if let Some(gov) = roles_event.governance {
            if gov_role_event_is_empty(&gov) {
                return Err(RunnerError::InvalidEvent {
                    location: "check_roles",
                    kind: error::InvalidEventKind::Empty {
                        what: "GovRoleEvent".to_owned(),
                    },
                });
            }

            let mut new_roles = governance.roles_gov.clone();

            gov_role_event_check_data(&gov, governance, &mut new_roles)?;

            governance.roles_gov = new_roles;
        }

        if let Some(schemas) = roles_event.schema {
            if schemas.is_empty() {
                return Err(RunnerError::InvalidEvent {
                    location: "check_roles",
                    kind: error::InvalidEventKind::Empty {
                        what: "SchemaIdRole vec".to_owned(),
                    },
                });
            }

            let mut new_roles = governance.roles_schema.clone();
            let mut seen_schema_ids: HashSet<SchemaType> = HashSet::new();

            for schema in schemas {
                if !seen_schema_ids.insert(schema.schema_id.clone()) {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_roles",
                        kind: error::InvalidEventKind::Duplicate {
                            what: "schema".to_owned(),
                            id: schema.schema_id.to_string(),
                        },
                    });
                }

                if schema_id_role_is_empty(&schema) {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_roles",
                        kind: error::InvalidEventKind::Empty {
                            what: "SchemaIdRole".to_owned(),
                        },
                    });
                }

                let Some(roles_schema) = new_roles.get_mut(&schema.schema_id)
                else {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_roles",
                        kind: error::InvalidEventKind::NotSchema {
                            id: schema.schema_id.to_string(),
                        },
                    });
                };

                schema_id_role_check_data(
                    &schema,
                    governance,
                    roles_schema,
                    &schema.schema_id,
                )?;
            }

            governance.roles_schema = new_roles;
        }

        if let Some(tracker_schemas) = roles_event.tracker_schemas {
            if tracker_schemas_role_event_is_empty(&tracker_schemas) {
                return Err(RunnerError::InvalidEvent {
                    location: "check_roles",
                    kind: error::InvalidEventKind::Empty {
                        what: "TrackerSchemasRoleEvent".to_owned(),
                    },
                });
            }

            let new_roles = governance.roles_tracker_schemas.clone();

            let new_roles = tracker_schemas_role_event_check_data(
                &tracker_schemas,
                governance,
                new_roles,
                &SchemaType::TrackerSchemas,
            )?;

            governance.roles_tracker_schemas = new_roles;
        }

        Ok(())
    }

    fn apply_schemas(
        schema_event: &SchemasEvent,
        governance: &mut GovernanceData,
    ) -> Result<AddRemoveChangeSchema, RunnerError> {
        fn validate_viewpoints(
            schema_id: &SchemaType,
            viewpoints: &[String],
            field: &str,
        ) -> Result<BTreeSet<String>, RunnerError> {
            let mut unique = BTreeSet::new();

            for viewpoint in viewpoints {
                if viewpoint != viewpoint.trim() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::InvalidValue {
                            field: format!("{field} for schema {}", schema_id),
                            reason:
                                "cannot have leading or trailing whitespace"
                                    .to_owned(),
                        },
                    });
                }

                if viewpoint.is_empty() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::Empty {
                            what: format!("{field} for schema {}", schema_id),
                        },
                    });
                }

                if viewpoint == &ReservedWords::AllViewpoints.to_string() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::ReservedWord {
                            field: format!("{field} for schema {}", schema_id),
                            value: ReservedWords::AllViewpoints.to_string(),
                        },
                    });
                }

                if viewpoint.len() > 100 {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::InvalidSize {
                            field: format!("{field} for schema {}", schema_id),
                            actual: viewpoint.len(),
                            max: 100,
                        },
                    });
                }

                if !unique.insert(viewpoint.clone()) {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::Duplicate {
                            what: field.to_owned(),
                            id: viewpoint.clone(),
                        },
                    });
                }
            }

            Ok(unique)
        }

        if schemas_event_is_empty(schema_event) {
            return Err(RunnerError::InvalidEvent {
                location: "check_schemas",
                kind: error::InvalidEventKind::Empty {
                    what: "SchemasEvent".to_owned(),
                },
            });
        }

        if let (Some(add), Some(remove)) =
            (&schema_event.add, &schema_event.remove)
        {
            let add_ids: HashSet<&SchemaType> =
                add.iter().map(|s| &s.id).collect();
            for r in remove {
                if add_ids.contains(r) {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::CannotModify {
                            what: r.to_string(),
                            reason: "cannot add and remove the same schema in the same event"
                                .to_owned(),
                        },
                    });
                }
            }
        }

        if let (Some(add), Some(change)) =
            (&schema_event.add, &schema_event.change)
        {
            let add_ids: HashSet<&SchemaType> =
                add.iter().map(|s| &s.id).collect();
            for c in change {
                if add_ids.contains(&c.actual_id) {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::CannotModify {
                            what: c.actual_id.to_string(),
                            reason: "cannot add and change the same schema in the same event"
                                .to_owned(),
                        },
                    });
                }
            }
        }

        let mut remove_schemas = HashSet::new();
        let mut add_schemas = HashSet::new();
        let mut change_schemas = HashSet::new();

        let mut new_schemas = governance.schemas.clone();

        if let Some(add) = schema_event.add.clone() {
            if add.is_empty() {
                return Err(RunnerError::InvalidEvent {
                    location: "check_schemas",
                    kind: error::InvalidEventKind::Empty {
                        what: "SchemaAdd vec".to_owned(),
                    },
                });
            }

            for new_schema in add {
                if !new_schema.id.is_valid() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::Empty {
                            what: "schema id".to_owned(),
                        },
                    });
                }

                let id_str = new_schema.id.to_string();
                if id_str != id_str.trim() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::InvalidValue {
                            field: "schema id".to_owned(),
                            reason:
                                "cannot have leading or trailing whitespace"
                                    .to_owned(),
                        },
                    });
                }

                if new_schema.id.len() > 100 {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::InvalidSize {
                            field: "schema id".to_owned(),
                            actual: new_schema.id.len(),
                            max: 100,
                        },
                    });
                }

                if new_schema.id == SchemaType::TrackerSchemas {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::ReservedWord {
                            field: "schema id".to_owned(),
                            value: ReservedWords::TrackerSchemas.to_string(),
                        },
                    });
                }

                if new_schema.id == SchemaType::Governance {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::ReservedWord {
                            field: "schema id".to_owned(),
                            value: ReservedWords::Governance.to_string(),
                        },
                    });
                }

                if new_schema.contract.is_empty() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::Empty {
                            what: format!(
                                "contract for schema {}",
                                new_schema.id
                            ),
                        },
                    });
                }

                if new_schema.contract.contains(' ') {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::InvalidValue {
                            field: format!(
                                "contract for schema {}",
                                new_schema.id
                            ),
                            reason: "cannot contain blank spaces".to_owned(),
                        },
                    });
                }

                if new_schemas
                    .insert(
                        new_schema.id.clone(),
                        Schema {
                            initial_value: ValueWrapper(
                                new_schema.initial_value,
                            ),
                            contract: new_schema.contract,
                            viewpoints: validate_viewpoints(
                                &new_schema.id,
                                &new_schema.viewpoints,
                                "viewpoints",
                            )?,
                        },
                    )
                    .is_some()
                {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::AlreadyExists {
                            what: "schema".to_owned(),
                            id: new_schema.id.to_string(),
                        },
                    });
                }

                add_schemas.insert(new_schema.id);
            }
        }

        if let Some(remove) = schema_event.remove.clone() {
            if remove.is_empty() {
                return Err(RunnerError::InvalidEvent {
                    location: "check_schemas",
                    kind: error::InvalidEventKind::Empty {
                        what: "remove schema vec".to_owned(),
                    },
                });
            }

            for remove_schema in &remove {
                if !remove_schema.is_valid() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::Empty {
                            what: "schema id to remove".to_owned(),
                        },
                    });
                }

                if new_schemas.remove(remove_schema).is_none() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::CannotRemove {
                            what: remove_schema.to_string(),
                            reason: "not a schema".to_owned(),
                        },
                    });
                }
            }

            remove_schemas = remove;
        }

        if let Some(change) = schema_event.change.clone() {
            if change.is_empty() {
                return Err(RunnerError::InvalidEvent {
                    location: "check_schemas",
                    kind: error::InvalidEventKind::Empty {
                        what: "SchemaChange vec".to_owned(),
                    },
                });
            }

            let mut seen_change_ids: HashSet<SchemaType> = HashSet::new();

            for change_schema in change {
                if !seen_change_ids.insert(change_schema.actual_id.clone()) {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::Duplicate {
                            what: "schema in change".to_owned(),
                            id: change_schema.actual_id.to_string(),
                        },
                    });
                }

                if schema_change_is_empty(&change_schema) {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::Empty {
                            what: format!(
                                "change data for schema {}",
                                change_schema.actual_id
                            ),
                        },
                    });
                }

                let Some(schema_data) =
                    new_schemas.get_mut(&change_schema.actual_id)
                else {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_schemas",
                        kind: error::InvalidEventKind::NotSchema {
                            id: change_schema.actual_id.to_string(),
                        },
                    });
                };

                if let Some(new_contract) = change_schema.new_contract {
                    if new_contract.is_empty() {
                        return Err(RunnerError::InvalidEvent {
                            location: "check_schemas",
                            kind: error::InvalidEventKind::Empty {
                                what: format!(
                                    "new contract for schema {}",
                                    change_schema.actual_id
                                ),
                            },
                        });
                    }

                    if new_contract.contains(' ') {
                        return Err(RunnerError::InvalidEvent {
                            location: "check_schemas",
                            kind: error::InvalidEventKind::InvalidValue {
                                field: format!(
                                    "new contract for schema {}",
                                    change_schema.actual_id
                                ),
                                reason: "cannot contain blank spaces"
                                    .to_owned(),
                            },
                        });
                    }

                    if new_contract == schema_data.contract {
                        return Err(RunnerError::InvalidEvent {
                            location: "check_schemas",
                            kind: error::InvalidEventKind::SameValue {
                                what: format!(
                                    "contract for schema {}",
                                    change_schema.actual_id
                                ),
                            },
                        });
                    }

                    schema_data.contract = new_contract;
                }

                if let Some(init_value) = change_schema.new_initial_value {
                    if init_value == schema_data.initial_value.0 {
                        return Err(RunnerError::InvalidEvent {
                            location: "check_schemas",
                            kind: error::InvalidEventKind::SameValue {
                                what: format!(
                                    "initial_value for schema {}",
                                    change_schema.actual_id
                                ),
                            },
                        });
                    }

                    schema_data.initial_value = ValueWrapper(init_value);
                }

                if let Some(new_viewpoints) = change_schema.new_viewpoints {
                    let new_viewpoints = validate_viewpoints(
                        &change_schema.actual_id,
                        &new_viewpoints,
                        "new viewpoints",
                    )?;

                    if new_viewpoints == schema_data.viewpoints {
                        return Err(RunnerError::InvalidEvent {
                            location: "check_schemas",
                            kind: error::InvalidEventKind::SameValue {
                                what: format!(
                                    "viewpoints for schema {}",
                                    change_schema.actual_id
                                ),
                            },
                        });
                    }

                    schema_data.viewpoints = new_viewpoints;
                    Self::adapt_creator_witnesses_to_schema_viewpoints(
                        governance,
                        &change_schema.actual_id,
                        &schema_data.viewpoints,
                    );
                }

                change_schemas.insert(change_schema.actual_id);
            }
        }

        governance.schemas = new_schemas;
        Ok((add_schemas, remove_schemas, change_schemas))
    }

    fn check_members(
        member_event: &MemberEvent,
        governance: &mut GovernanceData,
    ) -> Result<Vec<String>, RunnerError> {
        if member_event_is_empty(member_event) {
            return Err(RunnerError::InvalidEvent {
                location: "check_members",
                kind: error::InvalidEventKind::Empty {
                    what: "MemberEvent".to_owned(),
                },
            });
        }

        if let (Some(add), Some(remove)) =
            (&member_event.add, &member_event.remove)
        {
            let add_names: HashSet<String> =
                add.iter().map(|m| m.name.trim().to_owned()).collect();
            for r in remove {
                if add_names.contains(r.as_str()) {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::CannotModify {
                            what: r.clone(),
                            reason: "cannot add and remove the same member in the same event".to_owned(),
                        },
                    });
                }
            }
        }

        let mut new_members = governance.members.clone();

        if let Some(add) = member_event.add.clone() {
            if add.is_empty() {
                return Err(RunnerError::InvalidEvent {
                    location: "check_members",
                    kind: error::InvalidEventKind::Empty {
                        what: "NewMember vec".to_owned(),
                    },
                });
            }

            for new_member in add {
                if new_member.name != new_member.name.trim() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::InvalidValue {
                            field: "member name".to_owned(),
                            reason:
                                "cannot have leading or trailing whitespace"
                                    .to_owned(),
                        },
                    });
                }

                if new_member.name.is_empty() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::Empty {
                            what: "member name".to_owned(),
                        },
                    });
                }

                if new_member.name.len() > 100 {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::InvalidSize {
                            field: "member name".to_owned(),
                            actual: new_member.name.len(),
                            max: 100,
                        },
                    });
                }

                if new_member.name == ReservedWords::Any.to_string() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::ReservedWord {
                            field: "member name".to_owned(),
                            value: ReservedWords::Any.to_string(),
                        },
                    });
                }

                if new_member.name == ReservedWords::Witnesses.to_string() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::ReservedWord {
                            field: "member name".to_owned(),
                            value: ReservedWords::Witnesses.to_string(),
                        },
                    });
                }

                if new_member.name == ReservedWords::Owner.to_string() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::ReservedWord {
                            field: "member name".to_owned(),
                            value: ReservedWords::Owner.to_string(),
                        },
                    });
                }

                if new_member.key.is_empty() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::Empty {
                            what: format!("key for member {}", new_member.name),
                        },
                    });
                }

                if new_members
                    .insert(new_member.name.clone(), new_member.key)
                    .is_some()
                {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::AlreadyExists {
                            what: "member".to_owned(),
                            id: new_member.name,
                        },
                    });
                }
            }
        }

        let remove_members = if let Some(remove) = member_event.remove.clone() {
            if remove.is_empty() {
                return Err(RunnerError::InvalidEvent {
                    location: "check_members",
                    kind: error::InvalidEventKind::Empty {
                        what: "remove member vec".to_owned(),
                    },
                });
            }

            for remove_member in remove.clone() {
                if remove_member != remove_member.trim() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::InvalidValue {
                            field: "member name to remove".to_owned(),
                            reason:
                                "cannot have leading or trailing whitespace"
                                    .to_owned(),
                        },
                    });
                }

                if remove_member.is_empty() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::Empty {
                            what: "member name to remove".to_owned(),
                        },
                    });
                }

                if remove_member == ReservedWords::Owner.to_string() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::CannotRemove {
                            what: ReservedWords::Owner.to_string(),
                            reason: "governance owner cannot be removed"
                                .to_owned(),
                        },
                    });
                }

                if new_members.remove(&remove_member).is_none() {
                    return Err(RunnerError::InvalidEvent {
                        location: "check_members",
                        kind: error::InvalidEventKind::CannotRemove {
                            what: remove_member,
                            reason: "not a member".to_owned(),
                        },
                    });
                }
            }

            remove.iter().cloned().collect::<Vec<String>>()
        } else {
            vec![]
        };

        let members_name: HashSet<String> =
            new_members.keys().cloned().collect();
        let members_value: HashSet<PublicKey> =
            new_members.values().cloned().collect();

        if new_members.contains_key(&ReservedWords::Any.to_string()) {
            return Err(RunnerError::InvalidEvent {
                location: "check_members",
                kind: error::InvalidEventKind::ReservedWord {
                    field: "member name".to_owned(),
                    value: ReservedWords::Any.to_string(),
                },
            });
        }

        if new_members.contains_key(&ReservedWords::Witnesses.to_string()) {
            return Err(RunnerError::InvalidEvent {
                location: "check_members",
                kind: error::InvalidEventKind::ReservedWord {
                    field: "member name".to_owned(),
                    value: ReservedWords::Witnesses.to_string(),
                },
            });
        }

        if members_name.len() != members_value.len() {
            return Err(RunnerError::InvalidEvent {
                location: "check_members",
                kind: error::InvalidEventKind::Duplicate {
                    what: "member key".to_owned(),
                    id: "multiple members share the same key".to_owned(),
                },
            });
        }

        governance.members = new_members;

        Ok(remove_members)
    }
}

fn map_runtime_error_to_runner_error(error: RuntimeError) -> RunnerError {
    match error {
        // The wasmtime engine itself cannot be built: the node is broken,
        // not the contract — stays an internal error.
        RuntimeError::EngineCreation(details) => RunnerError::WasmError {
            operation: "create engine",
            details,
        },
        // Remaining instantiation failures are deterministic for the
        // same validated artifact (bad structure, a trapping `start`
        // function, fixed store limits): they are contract verdicts, not
        // node unavailability. Local memory/table ceilings are reported
        // separately as `ResourceLimit` above.
        RuntimeError::InstantiationFailed(details) => {
            RunnerError::ContractFailed {
                details: format!("instantiate contract: {details}"),
            }
        }
        RuntimeError::MemoryAllocationFailed(details) => {
            RunnerError::ResourceLimit {
                operation: "contract memory operation",
                details,
            }
        }
        // These contexts deserialize bytes produced by the contract (its
        // result buffers and final state): garbage there is a deterministic
        // contract failure, not a node serialization problem.
        RuntimeError::SerializationError { context, details }
            if matches!(
                context.as_str(),
                "execution result" | "final state json" | "init check result"
            ) =>
        {
            RunnerError::ContractFailed {
                details: format!(
                    "invalid contract output [{context}]: {details}"
                ),
            }
        }
        // Local (de)serialization of node data: internal error.
        RuntimeError::SerializationError { context, details } => {
            RunnerError::SerializationError { context, details }
        }
        // Everything else is deterministic given the same artifact and the
        // pinned engine: fuel is a fixed network-wide limit and module
        // loading behaves identically on every evaluator, so all of them
        // fail the same way. It is a contract failure (failed evaluation
        // vote), never a node crash — a pathological contract must not take
        // evaluators down.
        RuntimeError::PrecompileFailed(details) => {
            RunnerError::ContractFailed {
                details: format!("compile module: {}", details),
            }
        }
        RuntimeError::DeserializationFailed(details) => {
            RunnerError::ContractFailed {
                details: format!("load module: {}", details),
            }
        }
        RuntimeError::InvalidModule(kind) => RunnerError::ContractFailed {
            details: format!("validate module: {}", kind),
        },
        RuntimeError::EntryPointNotFound { function } => {
            RunnerError::ContractFailed {
                details: format!("entry point not found: {}", function),
            }
        }
        RuntimeError::ContractExecutionFailed(details) => {
            RunnerError::ContractFailed {
                details: format!("execute contract: {}", details),
            }
        }
        // Deterministic (same fuel budget on every node): a verdict
        // on the contract, never an Unavailable for this node.
        RuntimeError::OutOfFuel { stats } => RunnerError::ContractFailed {
            details: format!(
                "contract ran out of fuel after consuming {} units",
                stats.fuel_consumed
            ),
        },
        // A local ceiling (memory, table, stack or allocation) may be
        // larger on another evaluator: this node steps down instead of
        // voting against the contract.
        RuntimeError::ResourceLimit { resource, details } => {
            RunnerError::ResourceLimit {
                operation: "contract execution",
                details: format!("{resource} limit: {details}"),
            }
        }
        // Custom limits outside the WASM32 ABI are a local configuration
        // error, never a contract verdict.
        RuntimeError::InvalidLimits(details) => RunnerError::WasmError {
            operation: "validate wasm limits",
            details,
        },
        // Wall-clock, not fuel: a slower machine hits this while a
        // faster one completes, so the node steps down (unavailable)
        // instead of voting against the contract.
        RuntimeError::DeadlineExceeded => RunnerError::ResourceLimit {
            operation: "contract execution wall-clock",
            details: "contract did not finish within its wall-clock deadline"
                .to_owned(),
        },
        RuntimeError::FuelLimitError(details) => RunnerError::ContractFailed {
            details: format!("set fuel: {}", details),
        },
    }
}

#[derive(Debug, Clone)]
pub struct RunnerMessage {
    pub data: EvaluateInfo,
    pub is_owner: bool,
}

impl Message for RunnerMessage {}

#[derive(Debug, Clone)]
pub enum RunnerResponse {
    Ok { result: RunnerResult },
    Error(RunnerError),
}

impl Response for RunnerResponse {}

#[async_trait]
impl Actor for Runner {
    type Event = ();
    type Message = RunnerMessage;
    type Response = RunnerResponse;
    type SinkEvent = ();
    type ChildError = ActorError;
    type ChildFault = ActorError;

    fn get_span(_id: &str, parent_span: Option<Span>) -> tracing::Span {
        parent_span.map_or_else(
            || info_span!("Runner"),
            |parent_span| info_span!(parent: parent_span, "Runner"),
        )
    }
}

impl NotPersistentActor for Runner {}

#[async_trait]
impl Handler<Self> for Runner {
    async fn handle_message(
        &mut self,
        _: ActorPath,
        msg: RunnerMessage,
        ctx: &mut ActorContext<Self>,
    ) -> Result<RunnerResponse, ActorError> {
        match Self::execute_contract(ctx, &msg.data, msg.is_owner).await {
            Ok(result) => {
                debug!(
                    msg_type = "Execute",
                    approval_required = result.approval_required,
                    is_owner = msg.is_owner,
                    "Contract executed successfully"
                );
                Ok(RunnerResponse::Ok { result })
            }
            Err(e) => {
                error!(
                    msg_type = "Execute",
                    error = %e,
                    is_owner = msg.is_owner,
                    "Contract execution failed"
                );
                Ok(RunnerResponse::Error(e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use ave_common::identity::keys::{Ed25519Signer, KeyPair};
    use ave_common::{Namespace, SchemaType};

    use super::Runner;
    use crate::evaluation::runner::error::{InvalidEventKind, RunnerError};

    fn key() -> ave_common::identity::PublicKey {
        KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key()
    }

    fn schema() -> SchemaType {
        SchemaType::Type("M".to_owned())
    }

    fn transfer_to(
        holder: ave_common::identity::PublicKey,
        grant: Namespace,
        namespace: Namespace,
    ) -> Result<super::types::RunnerResult, RunnerError> {
        let old_owner = key();
        let members = BTreeSet::from([holder.clone(), old_owner.clone()]);
        let creators =
            BTreeMap::from([(holder.clone(), BTreeSet::from([grant]))]);
        Runner::execute_transfer_not_gov(
            &members,
            &creators,
            &holder,
            &old_owner,
            namespace,
            &schema(),
        )
    }

    #[test]
    fn transfer_creator_grant_is_exact() {
        // Exact grant: passes the creator gate.
        assert!(
            transfer_to(
                key(),
                Namespace::from("org.A.records.R1"),
                Namespace::from("org.A.records.R1"),
            )
            .is_ok()
        );
        // Parent grant for a child subject: rejected (Creator covers
        // exactly its namespace; hierarchy is for serving roles).
        let holder = key();
        let err = transfer_to(
            holder,
            Namespace::from("org.A.records"),
            Namespace::from("org.A.records.R1"),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            RunnerError::InvalidEvent {
                kind: InvalidEventKind::MissingRole { .. },
                ..
            }
        ));
    }

    /// Slow contract (host-call loop) hits the wall-clock deadline:
    /// the runner reports `ResourceLimit` (node steps down,
    /// `Unavailable`), never a `ContractFailed` vote against it.
    #[tokio::test(flavor = "current_thread")]
    async fn slow_contract_deadline_is_unavailable_not_verdict() {
        use std::sync::Arc;
        use std::time::Duration;

        use ave_common::ValueWrapper;
        use ave_contract_sdk::runtime::ContractRuntime;

        // Host-call loop: ms of wall time per negligible fuel, so the
        // epoch deadline (not fuel) fires. Same shape as the SDK's own
        // deadline test.
        let wat = r#"(module
            (import "env" "pointer_len" (func (param i32) (result i32)))
            (import "env" "alloc" (func (param i32) (result i32)))
            (import "env" "read_bytes" (func (param i32 i32 i32)))
            (import "env" "write_bytes" (func (param i32 i32 i32)))
            (memory (export "memory") 64)
            (func (export "main_function") (param i32 i32 i32 i32 i32) (result i32)
                (local $buf i32)
                (local.set $buf (call 1 (i32.const 1048576)))
                (loop $again
                    (call 3 (local.get $buf) (local.get $buf) (i32.const 1048576))
                    (br $again))
                i32.const 0)
        )"#;
        let wasm = wat::parse_str(wat).expect("test wat must parse");
        let runtime =
            Arc::new(ContractRuntime::new(None).expect("runtime must build"));
        let (module, _) =
            runtime.compile(&wasm).expect("test module must compile");
        let module = Arc::new(module);
        let null = ValueWrapper(serde_json::Value::Null);

        super::Runner::set_test_wall_timeout_for_tests(Duration::from_millis(
            300,
        ));
        let err = match super::Runner::execute_bounded(
            Arc::clone(&runtime),
            Arc::clone(&module),
            null.clone(),
            null.clone(),
            null.clone(),
            false,
            true,
        )
        .await
        {
            Ok(_) => panic!("loop must hit the wall-clock deadline"),
            Err(e) => e,
        };
        super::Runner::set_test_wall_timeout_for_tests(Duration::from_secs(60));
        assert!(
            matches!(err, RunnerError::ResourceLimit { .. }),
            "deadline must be ResourceLimit (Unavailable), never a vote: {err:?}"
        );
    }
}

#[cfg(test)]
mod resource_mapping_tests {
    use ave_contract_sdk::runtime::{
        ExecutionStats, ResourceKind, RuntimeError,
    };

    use super::{RunnerError, map_runtime_error_to_runner_error};

    #[test]
    fn local_resource_limit_is_unavailable_not_a_verdict() {
        let err =
            map_runtime_error_to_runner_error(RuntimeError::ResourceLimit {
                resource: ResourceKind::Memory,
                details: "memory growth denied".to_owned(),
            });
        assert!(matches!(err, RunnerError::ResourceLimit { .. }));
    }

    #[test]
    fn out_of_fuel_is_a_deterministic_contract_failure() {
        let stats = ExecutionStats {
            fuel_consumed: 123,
            memory_bytes: 0,
            fuel_exhausted: true,
        };
        let err = map_runtime_error_to_runner_error(RuntimeError::OutOfFuel {
            stats,
        });
        match err {
            RunnerError::ContractFailed { details } => {
                assert!(details.contains("123"))
            }
            other => panic!("expected ContractFailed, got {other:?}"),
        }
    }

    #[test]
    fn invalid_limits_are_a_local_configuration_error() {
        let err = map_runtime_error_to_runner_error(
            RuntimeError::InvalidLimits("too large".to_owned()),
        );
        assert!(matches!(err, RunnerError::WasmError { .. }));
    }

    #[test]
    fn deterministic_instantiation_failure_is_a_contract_failure() {
        let err = map_runtime_error_to_runner_error(
            RuntimeError::InstantiationFailed("start trapped".to_owned()),
        );
        match err {
            RunnerError::ContractFailed { details } => {
                assert!(details.contains("start trapped"))
            }
            other => panic!("expected ContractFailed, got {other:?}"),
        }
    }
}
