//! Reboot recovery of ephemeral tracker request managers: a kill
//! before the post-validation checkpoint restarts the request from
//! zero, a kill after it resumes distribution with identical bytes.
//! Both must apply the fact exactly once with a contiguous sn.

mod common;

use std::{sync::atomic::Ordering, time::Duration};

use ave_common::identity::PublicKey;
use ave_common::identity::keys::{Ed25519Signer, KeyPair};
use ave_common::{identity::DigestIdentifier, response::RequestState};
use ave_core::Api;
use ave_core::helpers::network::ActorMessage;
use ave_core::helpers::network::test_faults::{
    FaultAction, FaultDirection, FaultMessage, FaultRule,
};
use ave_network::{NodeType, RoutingNode};
use common::{
    NodeData, assert_tracker_fact_full, create_and_authorize_governance,
    create_nodes_and_connections, create_subject, emit_fact, get_events,
    get_subject, node_running, wait_request,
};
use futures::future::join_all;
use serde_json::json;
use test_log::test;

use crate::common::{
    CreateNodeConfig, CreateNodesAndConnectionsConfig, EXAMPLE_CONTRACT,
    PORT_COUNTER, create_node,
};

/// Three nodes sharing a governance: the first owns it, the second
/// creates a subject and is the one under test (it reboots
/// mid-request), the third witnesses.
async fn setup() -> (
    NodeData,
    NodeData,
    Vec<tempfile::TempDir>,
    ave_common::identity::DigestIdentifier,
    ave_common::identity::DigestIdentifier,
) {
    let (nodes, dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = nodes[0].api.clone();
    let creator = nodes[1].api.clone();
    let witness = nodes[2].api.clone();

    let governance_id = create_and_authorize_governance(
        &owner_governance,
        vec![&creator, &witness],
    )
    .await;

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": creator.public_key()
                },
                {
                    "name": "AveNode3",
                    "key": witness.public_key()
                }
            ]
        },
        "schemas": {
            "add": [
                {
                    "id": "Example",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                        "three": 0
                    }
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "witness": [
                        "AveNode2", "AveNode3"
                    ]
                }
            },
            "schema":
                [
                {
                    "schema_id": "Example",
                        "add": {
                            "evaluator": [
                                {
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ],
                            "validator": [
                                {
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ],
                            "witness": [
                                {
                                    "name": "AveNode3",
                                    "namespace": []
                                }
                            ],
                            "creator": [
                                {
                                    "name": "AveNode2",
                                    "namespace": [],
                                    "quantity": "infinity"
                                }
                            ],
                            "issuer": [
                                {
                                    "name": "Any",
                                    "namespace": []
                                }
                            ]
                        }
                }
            ]
        }
    });

    emit_fact(&owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // The creator must see the roles before issuing tracker events.
    let _state = get_subject(&creator, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    let (subject_id, _) =
        create_subject(&creator, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    let mut nodes_iter = nodes.into_iter();
    let bootstrap_node = nodes_iter.next().unwrap();
    let owner_node = nodes_iter.next().unwrap();
    (bootstrap_node, owner_node, dirs, governance_id, subject_id)
}

/// Waits until the request parks in `Validation` (or slips to
/// `Distribution` first). A terminal state is a loud failure, never
/// a silent pass: reaching `Finish` before the kill would exercise no
/// recovery at all.
async fn wait_validation_or_distribution(
    api: &Api,
    request_id: DigestIdentifier,
) {
    let started = tokio::time::Instant::now();
    let mut last_state = None;
    let mut last_error: Option<String> = None;
    loop {
        match api.get_request_state(request_id.clone()).await {
            Ok(state) => {
                last_state = Some(state.state.clone());
                match &state.state {
                    RequestState::Validation | RequestState::Distribution => {
                        return;
                    }
                    RequestState::Finish
                    | RequestState::Abort { .. }
                    | RequestState::Invalid { .. } => {
                        panic!(
                            "request reached terminal state {:?} before the kill",
                            state.state
                        );
                    }
                    _ => {}
                }
            }
            Err(error) => last_error = Some(error.to_string()),
        }
        assert!(
            started.elapsed() < Duration::from_secs(180),
            "timeout waiting for Validation/Distribution; last state: {last_state:?}; last error: {}",
            last_error.as_deref().unwrap_or("<none>")
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until the request parks in `Distribution` — only the
/// distribution hold makes it wait there. `Finish` before the kill
/// means the hold did not bite and fails loud.
async fn wait_distribution(api: &Api, request_id: DigestIdentifier) {
    let started = tokio::time::Instant::now();
    let mut last_state = None;
    let mut last_error: Option<String> = None;
    loop {
        match api.get_request_state(request_id.clone()).await {
            Ok(state) => {
                last_state = Some(state.state.clone());
                match &state.state {
                    RequestState::Distribution => return,
                    RequestState::Finish
                    | RequestState::Abort { .. }
                    | RequestState::Invalid { .. } => {
                        panic!(
                            "request reached terminal state {:?} before the kill",
                            state.state
                        );
                    }
                    _ => {}
                }
            }
            Err(error) => last_error = Some(error.to_string()),
        }
        assert!(
            started.elapsed() < Duration::from_secs(180),
            "timeout waiting for Distribution; last state: {last_state:?}; last error: {}",
            last_error.as_deref().unwrap_or("<none>")
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Stops `node` and boots it back with the same keys and databases,
/// like `updown.rs`: the rebooted node carries no fault rules.
async fn reboot_owner(
    bootstrap: &NodeData,
    mut node: NodeData,
    dirs: &[tempfile::TempDir],
) -> NodeData {
    node.token.cancel();
    join_all(node.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.api.peer_id().to_string(),
        address: vec![bootstrap.listen_address.clone()],
    }];

    let (node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        keys: Some(node.keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    node
}

#[test(tokio::test)]
// Kill before the post-validation checkpoint: only the intake
// checkpoint exists, so boot restarts the request from zero and the
// fact lands exactly once.
async fn tracker_request_reboots_from_zero_before_commit() {
    let (bootstrap, owner, dirs, _governance_id, subject_id) = setup().await;

    // Stuck validation cannot commit: a held ValidationRes never
    // lets this node finish it, so the kill below lands pre-commit
    // (first Validation sighting). The distribution hold below is
    // belt and braces: if the kill still landed post-commit, the
    // request parks in Distribution instead of finishing unseen, and
    // the reboot resumes it — same assertions either way.
    for (direction, message) in [
        (FaultDirection::Inbound, FaultMessage::ValidationRes),
        (
            FaultDirection::Outbound,
            FaultMessage::DistributionLastEventReq,
        ),
    ] {
        owner
            .api
            .test_install_fault(FaultRule {
                direction,
                message,
                peer: None,
                remaining: None,
                action: FaultAction::Hold,
            })
            .await
            .unwrap();
    }

    let payload = json!({"ModOne": {"data": 1}});
    let request_id =
        emit_fact(&owner.api, subject_id.clone(), payload.clone(), false)
            .await
            .unwrap();
    wait_validation_or_distribution(&owner.api, request_id.clone()).await;

    let owner = reboot_owner(&bootstrap, owner, &dirs).await;

    wait_request(&owner.api, request_id).await.unwrap();

    let state = get_subject(&owner.api, subject_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 1);
    let events = get_events(&owner.api, subject_id.clone(), 2, true)
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    let last = events.last().unwrap();
    assert_eq!(last.sn, 1);
    assert_tracker_fact_full(&last.event, payload, &[]);
}

#[test(tokio::test)]
// Kill once the committed ledger checkpoint exists: boot resumes
// distribution with identical bytes instead of re-validating, so no
// second sn is ever allocated for the same fact.
async fn tracker_request_resumes_distribution_after_commit() {
    let (bootstrap, owner, dirs, _governance_id, subject_id) = setup().await;

    // Held distribution cannot finish: the manager is stuck in
    // Distribution with its checkpoint durable. Reaching that state
    // is observable, so the kill below always lands post-commit —
    // the tracking update travels after the checkpoint persist.
    owner
        .api
        .test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::DistributionLastEventReq,
            peer: None,
            remaining: None,
            action: FaultAction::Hold,
        })
        .await
        .unwrap();

    let payload = json!({"ModOne": {"data": 2}});
    let request_id =
        emit_fact(&owner.api, subject_id.clone(), payload.clone(), false)
            .await
            .unwrap();
    wait_distribution(&owner.api, request_id.clone()).await;

    let owner = reboot_owner(&bootstrap, owner, &dirs).await;

    wait_request(&owner.api, request_id).await.unwrap();

    let state = get_subject(&owner.api, subject_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 1);
    let events = get_events(&owner.api, subject_id.clone(), 2, true)
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    let last = events.last().unwrap();
    assert_eq!(last.sn, 1);
    assert_tracker_fact_full(&last.event, payload, &[]);
}

async fn held_ledger_reqs(
    api: &Api,
    subject: &DigestIdentifier,
) -> Vec<(String, Option<u64>, Option<u64>, u64)> {
    api.test_held_outbound()
        .await
        .unwrap()
        .into_iter()
        .filter_map(|m| match m.message {
            ActorMessage::DistributionLedgerReq {
                actual_sn,
                target_sn,
                subject_id,
                ..
            } if subject_id == *subject => Some((
                m.info.receiver.to_string(),
                actual_sn,
                target_sn,
                m.info.version,
            )),
            _ => None,
        })
        .collect()
}

/// Releases one genuine governance response and proves the exact
/// deferred-acquisition boundary in both Request copy modes.
async fn assert_request_copy_fallback(
    learner: &Api,
    governance_id: DigestIdentifier,
    tip: u64,
    base_count: u64,
) {
    learner.test_pause_copy_decision(true).await.unwrap();
    assert_eq!(learner.test_release_held().await.unwrap(), 1);
    learner
        .test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::DistributionLedgerReq,
            peer: None,
            remaining: None,
            action: FaultAction::Hold,
        })
        .await
        .unwrap();
    for _ in 0..100 {
        if learner.test_copy_decision_hold_count().await.unwrap() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(learner.test_copy_decision_hold_count().await.unwrap(), 1);
    get_subject(learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();
    assert!(
        !learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .unwrap()
            .is_empty(),
        "the applied schema must leave a real deferred marker"
    );
    assert_eq!(
        learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap(),
        base_count,
        "the paused completion must not add an acquisition"
    );
    learner.test_pause_copy_decision(false).await.unwrap();

    for _ in 0..100 {
        let decisions = learner
            .test_copy_decisions(governance_id.clone(), tip)
            .await
            .unwrap();
        if decisions.iter().any(|(_, notified, late, fallback)| {
            !notified && !late && *fallback
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let decisions = learner
        .test_copy_decisions(governance_id.clone(), tip)
        .await
        .unwrap();
    assert!(
        decisions.iter().all(|(generation, ..)| *generation == 0),
        "every Request completion must carry generation zero: {decisions:?}"
    );
    assert!(
        decisions.iter().any(|(_, notified, late, fallback)| {
            !notified && !late && *fallback
        }),
        "the Request response must run the direct fallback, got {decisions:?}"
    );
    for _ in 0..100 {
        if learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap()
            == base_count + 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap(),
        base_count + 1,
        "the Request copy must add exactly one acquisition"
    );
    let artifact_name = format!("{governance_id}_Other");
    for _ in 0..100 {
        if learner.test_has_contract_module(&artifact_name).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        learner.test_has_contract_module(&artifact_name).await,
        "the deferred pass must make the Other artifact available"
    );
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .unwrap(),
            base_count + 1,
            "the acquisition must stay at baseline plus one while quiescent"
        );
        assert!(
            learner
                .test_governance_pending_acquisitions(governance_id.clone())
                .await
                .unwrap()
                .is_empty(),
            "the deferred marker must stay cleared"
        );
    }
}

#[test(tokio::test)]
// A Request-driven governance reboot with two witnesses completes its
// deferred acquisition: the multi-witness copy sends generation zero,
// the updater stops after selecting, and the genuine response runs the
// direct fallback exactly once instead of being lost as unknown.
async fn governance_reboot_request_runs_deferred_acquisition() {
    use std::str::FromStr;

    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0], vec![0]],
            always_accept: true,
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let w1 = nodes[1].api.clone();
    let w2 = nodes[2].api.clone();
    let learner = nodes[3].api.clone();
    let w1_key = PublicKey::from_str(w1.public_key()).unwrap();
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&w1, &w2, &learner]).await;
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [
                {"name": "W1", "key": w1.public_key()},
                {"name": "W2", "key": w2.public_key()},
                {"name": "Learner", "key": learner.public_key()},
            ]},
            "roles": {
                "governance": {"add": {"witness": ["W2", "Learner"]}},
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [{"name": "Owner", "namespace": []}],
                        "validator": [
                            {"name": "Owner", "namespace": []},
                            {"name": "Learner", "namespace": []},
                        ],
                        "witness": [
                            {"name": "W1", "namespace": []},
                            {"name": "W2", "namespace": []},
                        ],
                        "creator": [
                            {
                                "name": "Owner",
                                "namespace": [],
                                "quantity": "infinity",
                                "witnesses": [],
                            },
                            {
                                "name": "Learner",
                                "namespace": [],
                                "quantity": "infinity",
                                "witnesses": [
                                    {"name": "W1", "viewpoints": []},
                                ],
                            },
                        ],
                        "issuer": [
                            {"name": "Owner", "namespace": []},
                            {"name": "Learner", "namespace": []},
                        ],
                    },
                }],
            },
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
            }]},
        }),
        true,
    )
    .await
    .unwrap();
    let gov_tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(gov_tip >= 1, "setup must advance governance");
    w2.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&w2, governance_id.clone(), Some(gov_tip), true)
        .await
        .unwrap();
    // W1 only receives the schema configuration; it is not a
    // governance witness and never joins the Request sweep.
    w1.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&w1, governance_id.clone(), Some(gov_tip), true)
        .await
        .unwrap();
    // The initial configuration arrives at W2 and the learner through
    // ordinary live pushes; the Request baseline is measured afterwards.
    for api in [&w2, &learner] {
        get_subject(api, governance_id.clone(), Some(gov_tip), true)
            .await
            .unwrap();
    }
    // From here on the learner only advances through the driven pull.
    for api in [&owner, &w1, &w2] {
        for message in [
            FaultMessage::DistributionLastEventReq,
            FaultMessage::DistributionLastEventRes,
        ] {
            api.test_install_fault(FaultRule {
                direction: FaultDirection::Outbound,
                message,
                peer: Some(learner_key.clone()),
                remaining: None,
                action: FaultAction::Drop,
            })
            .await
            .unwrap();
        }
    }
    // Only the Create distribution to W1 is discarded. The Request
    // probes to Owner and W2 remain available for the two-offer sweep.
    learner
        .test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::DistributionLastEventReq,
            peer: Some(w1_key.clone()),
            remaining: None,
            action: FaultAction::Drop,
        })
        .await
        .unwrap();
    learner
        .test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::DistributionLedgerReq,
            peer: None,
            remaining: None,
            action: FaultAction::Hold,
        })
        .await
        .unwrap();

    // A new schema makes the deferred acquisition observable. Owner
    // and W2 reach this tip through normal distribution; the learner
    // stays at gov_tip until the Request reboot.
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{
                "name": "Extra",
                "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
                    .public_key()
                    .to_string(),
            }]},
            "schemas": {"add": [{
                "id": "Other",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
            }]},
            "roles": {"schema": [{
                "schema_id": "Other",
                "add": {
                    "evaluator": [
                        {"name": "Owner", "namespace": []},
                        {"name": "Learner", "namespace": []},
                    ],
                    "validator": [{"name": "Owner", "namespace": []}],
                    "witness": [
                        {"name": "W1", "namespace": []},
                        {"name": "W2", "namespace": []},
                    ],
                    "creator": [{
                        "name": "Owner",
                        "namespace": [],
                        "quantity": "infinity",
                        "witnesses": [],
                    }],
                    "issuer": [{"name": "Owner", "namespace": []}],
                },
            }]},
        }),
        true,
    )
    .await
    .unwrap();
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(tip > gov_tip, "the reboot must have a newer tip to copy");
    get_subject(&w2, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();

    // Pin two genuine offers before allowing either to reach the
    // learner. Create validation itself detects the newer governance
    // and enters the real Normal reboot before registering the tracker.
    for api in [&owner, &w2] {
        api.test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::UpdateOffer,
            peer: Some(learner_key.clone()),
            remaining: Some(1),
            action: FaultAction::Hold,
        })
        .await
        .unwrap();
    }
    let (_subject_id, manager_name) =
        create_subject(&learner, governance_id.clone(), "Example", "", false)
            .await
            .unwrap();
    for api in [&owner, &w2] {
        let mut offered = false;
        for _ in 0..100 {
            offered = api.test_held_outbound().await.unwrap().iter().any(
                |message| {
                    matches!(
                        &message.message,
                        ActorMessage::UpdateOffer { offer } if offer.sn == tip
                    )
                },
            );
            if offered {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(offered, "both selected witnesses must offer the real tip");
        assert_eq!(api.test_release_held().await.unwrap(), 1);
    }
    // Exactly one selected pull follows the two offers. Its target and
    // generation must come from the Request path, never from Auth.
    for _ in 0..100 {
        if held_ledger_reqs(&learner, &governance_id).await.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let reqs = held_ledger_reqs(&learner, &governance_id).await;
    assert_eq!(reqs.len(), 1, "one supervised pull expected: {reqs:?}");
    let (receiver, actual, target, version) = reqs[0].clone();
    assert!(receiver == owner.public_key() || receiver == w2.public_key());
    assert_eq!(actual, Some(gov_tip));
    assert_eq!(target, Some(tip));

    // Once both offers arrive the Request updater selects and stops.
    let mut stopped = false;
    for _ in 0..100 {
        stopped = !learner
            .test_request_update_alive(manager_name.clone())
            .await
            .unwrap();
        if stopped {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(stopped, "the Request updater must stop after selecting");
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "no Auth updater may certify this Request copy"
    );
    assert!(
        !learner
            .test_gov_manual_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "no manual updater may certify this Request copy"
    );
    assert_eq!(
        learner
            .get_subject_state(governance_id.clone())
            .await
            .unwrap()
            .sn,
        gov_tip,
        "only the held Request response may advance the extra schema"
    );
    let base_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .unwrap();
    let baseline_decisions = learner
        .test_copy_decisions(governance_id.clone(), tip)
        .await
        .unwrap();
    assert!(
        baseline_decisions.is_empty(),
        "no completion at the new tip may precede the held response"
    );

    assert_request_copy_fallback(
        &learner,
        governance_id.clone(),
        tip,
        base_count,
    )
    .await;
    assert_eq!(version, 0, "Request copy must use generation zero");
    node_running(&learner).await.unwrap();

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
// The single-witness reboot uses the direct Request branch: no Update
// actor, no supervised target and the same exactly-once deferred pass.
async fn governance_reboot_single_witness_runs_deferred_acquisition() {
    use std::str::FromStr;

    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [
                {"name": "Learner", "key": learner.public_key()},
            ]},
            "roles": {
                "governance": {"add": {"witness": ["Learner"]}},
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [{"name": "Owner", "namespace": []}],
                        "validator": [{"name": "Owner", "namespace": []}],
                        "witness": [{"name": "Owner", "namespace": []}],
                        "creator": [
                            {
                                "name": "Owner",
                                "namespace": [],
                                "quantity": "infinity",
                                "witnesses": [],
                            },
                            {
                                "name": "Learner",
                                "namespace": [],
                                "quantity": "infinity",
                                "witnesses": [
                                    {"name": "Owner", "viewpoints": []},
                                ],
                            },
                        ],
                        "issuer": [
                            {"name": "Owner", "namespace": []},
                            {"name": "Learner", "namespace": []},
                        ],
                    },
                }],
            },
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
            }]},
        }),
        true,
    )
    .await
    .unwrap();
    let gov_tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    get_subject(&learner, governance_id.clone(), Some(gov_tip), true)
        .await
        .unwrap();

    for message in [
        FaultMessage::DistributionLastEventReq,
        FaultMessage::DistributionLastEventRes,
    ] {
        owner
            .test_install_fault(FaultRule {
                direction: FaultDirection::Outbound,
                message,
                peer: Some(learner_key.clone()),
                remaining: None,
                action: FaultAction::Drop,
            })
            .await
            .unwrap();
    }
    learner
        .test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::DistributionLastEventReq,
            peer: Some(owner_key.clone()),
            remaining: None,
            action: FaultAction::Drop,
        })
        .await
        .unwrap();
    learner
        .test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::DistributionLedgerReq,
            peer: None,
            remaining: None,
            action: FaultAction::Hold,
        })
        .await
        .unwrap();

    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "schemas": {"add": [{
                "id": "Other",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
            }]},
            "roles": {"schema": [{
                "schema_id": "Other",
                "add": {
                    "evaluator": [
                        {"name": "Owner", "namespace": []},
                        {"name": "Learner", "namespace": []},
                    ],
                    "validator": [{"name": "Owner", "namespace": []}],
                    "witness": [{"name": "Owner", "namespace": []}],
                    "creator": [{
                        "name": "Owner",
                        "namespace": [],
                        "quantity": "infinity",
                        "witnesses": [],
                    }],
                    "issuer": [{"name": "Owner", "namespace": []}],
                },
            }]},
        }),
        true,
    )
    .await
    .unwrap();
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(tip > gov_tip);

    let (_subject_id, manager_name) =
        create_subject(&learner, governance_id.clone(), "Example", "", false)
            .await
            .unwrap();
    // The direct pull must be recorded with the real request id before
    // it is released: the wire shape alone does not identify the
    // single-witness branch, version-sync emits the same shape.
    let manager_name_str = manager_name.to_string();
    let governance_id_str = governance_id.to_string();
    let owner_key_str = owner.public_key().to_owned();
    let direct_mode = "DirectRequest".to_owned();
    let mut origins = Vec::new();
    for _ in 0..100 {
        origins = learner
            .test_direct_request_origins()
            .await
            .expect("direct origins must be readable");
        if origins.iter().any(|(request_id, gov, witness, mode)| {
            request_id == &manager_name_str
                && gov == &governance_id_str
                && witness == &owner_key_str
                && mode == &direct_mode
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        origins.iter().any(|(request_id, gov, witness, mode)| {
            request_id == &manager_name_str
                && gov == &governance_id_str
                && witness == &owner_key_str
                && mode == &direct_mode
        }),
        "the direct pull must be recorded with the real request id, got {origins:?}"
    );
    for _ in 0..100 {
        if held_ledger_reqs(&learner, &governance_id).await.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let reqs = held_ledger_reqs(&learner, &governance_id).await;
    assert_eq!(reqs.len(), 1, "one direct Request pull expected: {reqs:?}");
    let (receiver, actual, target, version) = reqs[0].clone();
    assert_eq!(receiver, owner.public_key());
    assert_eq!(actual, Some(gov_tip));
    assert_eq!(target, None, "single-witness copy stays open-ended");
    assert_eq!(version, 0, "single-witness copy uses generation zero");
    assert!(
        !learner
            .test_request_update_alive(manager_name.clone())
            .await
            .unwrap(),
        "the direct single-witness branch never creates an Update actor"
    );
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "no Auth updater may certify this Request copy"
    );
    assert!(
        !learner
            .test_gov_manual_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "no manual updater may certify this Request copy"
    );
    assert_eq!(
        learner
            .get_subject_state(governance_id.clone())
            .await
            .unwrap()
            .sn,
        gov_tip
    );
    let base_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .unwrap();
    assert!(
        learner
            .test_copy_decisions(governance_id.clone(), tip)
            .await
            .unwrap()
            .is_empty()
    );

    assert_request_copy_fallback(
        &learner,
        governance_id.clone(),
        tip,
        base_count,
    )
    .await;
    node_running(&learner).await.unwrap();

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// A version-sync round never records a direct single-witness origin:
/// the record is written only by the single-witness branch of
/// `init_update`. Service nodes sync to the tip (running genuine
/// version-sync rounds), then one more round is driven on demand and
/// its idle certification is awaited before asserting the origin log
/// is unchanged.
#[test(tokio::test)]
async fn governance_reboot_version_sync_writes_no_direct_origin() {
    use std::str::FromStr;

    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            is_service: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [
                {"name": "Learner", "key": learner.public_key()},
            ]},
            "roles": {
                "governance": {"add": {"witness": ["Learner"]}},
            },
        }),
        true,
    )
    .await
    .unwrap();
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    learner.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();

    // No RequestManager runs in this flow (`update_subject` drives the
    // Auth updater directly), so no single-witness branch can record:
    // the log must stay empty even after a genuine sync.
    let before = learner
        .test_direct_request_origins()
        .await
        .expect("direct origins must be readable");
    assert!(
        before.is_empty(),
        "no RequestManager runs here, so nothing may be recorded, got {before:?}"
    );

    // Drive one more version-sync round and wait until a LATER round
    // processes a genuine response: answers are recorded for every
    // processed PeerVersion with its generation and current round, so
    // an entry naming a round past the tip round proves a response
    // was delivered and handled without any newer version to pull.
    let (tip_round, _, _) = learner
        .test_version_sync_state(governance_id.clone())
        .await
        .expect("version sync state must be readable");
    learner
        .test_version_sync_tick(governance_id.clone())
        .await
        .expect("version sync tick must be deliverable");
    let mut later_answer = false;
    for _ in 0..300 {
        let mut seen = false;
        for generation in tip_round + 1..=tip_round + 6 {
            let entries = learner
                .test_version_answers(
                    governance_id.clone(),
                    owner_key.clone(),
                    generation,
                )
                .await
                .expect("version answers must be readable");
            if entries
                .iter()
                .any(|(current_round, _)| *current_round > tip_round)
            {
                seen = true;
                break;
            }
        }
        if seen {
            later_answer = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        later_answer,
        "a later version-sync round must process a genuine response"
    );
    let after = learner
        .test_direct_request_origins()
        .await
        .expect("direct origins must be readable");
    assert_eq!(
        after, before,
        "the version-sync round must not write any direct origin"
    );
    node_running(&learner).await.unwrap();
    node_running(&owner).await.unwrap();

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
// Oversized collections are rejected before signing or persisting,
// so the queue never holds an unreadable entry and a reboot stays
// clean.
async fn fact_payload_beyond_reader_limit_is_rejected_before_persist() {
    let (bootstrap, owner, dirs, _governance_id, subject_id) = setup().await;

    let oversized = serde_json::Value::Array(vec![
        serde_json::Value::Null;
        ave_common::MAX_COLLECTION_SIZE
            as usize
            + 1
    ]);
    let bad = ave_common::request::EventRequest::Fact(
        ave_common::request::FactRequest {
            subject_id: subject_id.clone(),
            payload: ave_common::ValueWrapper(oversized),
            viewpoints: Default::default(),
        },
    );
    let err = owner
        .api
        .own_request(bad)
        .await
        .expect_err("oversized fact must be rejected");
    assert!(
        err.to_string().contains("exceeds maximum")
            || err.to_string().contains("too large"),
        "unexpected rejection: {err:?}"
    );

    let payload = json!({"ModOne": {"data": 7}});
    let request_id =
        emit_fact(&owner.api, subject_id.clone(), payload.clone(), true)
            .await
            .unwrap();
    wait_request(&owner.api, request_id).await.unwrap();

    let owner = reboot_owner(&bootstrap, owner, &dirs).await;
    let payload = json!({"ModOne": {"data": 8}});
    let request_id =
        emit_fact(&owner.api, subject_id.clone(), payload.clone(), true)
            .await
            .unwrap();
    wait_request(&owner.api, request_id).await.unwrap();
}
