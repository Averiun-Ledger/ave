mod common;

use ave_common::bridge::request::{ApprovalState, ApprovalStateRes};
use ave_common::identity::keys::Ed25519Signer;
use ave_common::identity::{DigestIdentifier, KeyPair, PublicKey};
use ave_common::response::RequestState;
use ave_core::{Api, auth::AuthWitness};
use common::{
    EXAMPLE_CONTRACT, create_and_authorize_governance,
    create_nodes_and_connections, create_subject, emit_confirm, emit_fact,
    emit_reject, emit_transfer, get_subject,
};

use ave_network::{NodeType, RoutingNode};
use futures::future::join_all;
use serde_json::json;
use std::{str::FromStr, sync::atomic::Ordering, time::Duration};
use test_log::test;

use crate::common::{
    CreateNodeConfig, CreateNodesAndConnectionsConfig, PORT_COUNTER,
    create_node, emit_approve, emit_eol, node_running, wait_request_state,
};

/// Polls until `node` has a stored approval collection for the exact
/// request id, optionally in the given state. Bounded with diagnostics:
/// tests that observe a pending vote before killing/restarting a node
/// must not rely on a fixed settle sleep.
async fn wait_approval_request_registered(
    node: &Api,
    governance_id: DigestIdentifier,
    request_id: DigestIdentifier,
    state: Option<ApprovalState>,
) -> Result<(), Box<dyn std::error::Error>> {
    let started = tokio::time::Instant::now();
    let wanted = request_id.to_string();
    loop {
        let last_seen = match node
            .get_approval(governance_id.clone(), None)
            .await
        {
            Ok(Some(stored))
                if stored.request_id == wanted
                    && state.as_ref().is_none_or(|s| &stored.state == s) =>
            {
                return Ok(());
            }
            Ok(Some(other)) => format!(
                "request {} in state {:?}",
                other.request_id, other.state
            ),
            Ok(None) => "<none>".to_owned(),
            Err(error) => error.to_string(),
        };
        if started.elapsed() >= Duration::from_secs(30) {
            return Err(format!(
                "approval collection for request {request_id} not registered on {} in time; last seen: {last_seen}",
                node.public_key()
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[test(tokio::test)]
// todos los eventos de una gobernanza
async fn gov_life() {
    let (mut nodes, dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            ..Default::default()
        })
        .await;
    let bootstrap = nodes[0].api.clone();
    let owner = &nodes[1].api.clone();

    let governance_id =
        create_and_authorize_governance(owner, vec![&bootstrap]).await;

    nodes[1].token.cancel();
    join_all(nodes[1].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (mut node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        keys: Some(nodes[1].keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    // add node bootstrap and ephemeral to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "boot",
                    "key": bootstrap.public_key()
                },
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "witness": ["boot"],
                    "approver": ["boot"]
                }
            }
        },
        "policies": {
            "governance": {
                "change": {
                    "approve": {
                        "fixed": 100
                    }
                }
            }
        },
    });

    let request_id = emit_fact(&owner, governance_id.clone(), json, false)
        .await
        .unwrap();
    wait_request_state(
        &owner,
        request_id.clone(),
        Some(RequestState::Approval),
    )
    .await
    .unwrap();
    wait_approval_request_registered(
        &owner,
        governance_id.clone(),
        request_id.clone(),
        Some(ApprovalState::Pending),
    )
    .await
    .unwrap();

    node_new_owner.token.cancel();
    join_all(node_new_owner.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (mut node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        keys: Some(node_new_owner.keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    emit_approve(
        &owner,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        true,
    )
    .await
    .unwrap();

    let _state = get_subject(&owner, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    let fake_node = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    // add new fake member to governance
    let json = json!({
    "members": {
        "add": [
            {
                "name": "AveNode1",
                "key": fake_node
            }
        ]
    }});

    let request_id = emit_fact(&owner, governance_id.clone(), json, false)
        .await
        .unwrap();
    wait_request_state(
        &owner,
        request_id.clone(),
        Some(RequestState::Approval),
    )
    .await
    .unwrap();
    wait_approval_request_registered(
        &bootstrap,
        governance_id.clone(),
        request_id.clone(),
        Some(ApprovalState::Pending),
    )
    .await
    .unwrap();

    node_new_owner.token.cancel();
    join_all(node_new_owner.handler.iter_mut()).await;

    emit_approve(
        &bootstrap,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        false,
    )
    .await
    .unwrap();

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (mut node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        keys: Some(node_new_owner.keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    emit_approve(
        &owner,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        true,
    )
    .await
    .unwrap();

    let _state = get_subject(&owner, governance_id.clone(), Some(2), true)
        .await
        .unwrap();

    node_new_owner.token.cancel();
    join_all(node_new_owner.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (mut node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_new_owner.keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    emit_transfer(
        &owner,
        governance_id.clone(),
        PublicKey::from_str(bootstrap.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();

    let _state = get_subject(&owner, governance_id.clone(), Some(3), true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, governance_id.clone(), Some(3), true)
        .await
        .unwrap();

    node_new_owner.token.cancel();
    join_all(node_new_owner.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (mut node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_new_owner.keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    nodes[0].token.cancel();
    join_all(nodes[0].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(nodes[0].keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    owner
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(
                PublicKey::from_str(bootstrap.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();

    assert_eq!(owner.get_pending_transfers(1000, 0).await.unwrap().len(), 1);
    assert_eq!(
        bootstrap
            .get_pending_transfers(1000, 0)
            .await
            .unwrap()
            .len(),
        1
    );

    emit_reject(&bootstrap, governance_id.clone(), true)
        .await
        .unwrap();

    owner.update_subject(governance_id.clone()).await.unwrap();

    let _state = get_subject(&owner, governance_id.clone(), Some(4), true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, governance_id.clone(), Some(4), true)
        .await
        .unwrap();

    node_new_owner.token.cancel();
    join_all(node_new_owner.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![node_bootstrap.listen_address.clone()],
    }];

    let (mut node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_new_owner.keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    assert_eq!(owner.get_pending_transfers(1000, 0).await.unwrap().len(), 0);
    assert_eq!(
        bootstrap
            .get_pending_transfers(1000, 0)
            .await
            .unwrap()
            .len(),
        0
    );

    emit_transfer(
        &owner,
        governance_id.clone(),
        PublicKey::from_str(bootstrap.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();

    let _state = get_subject(&owner, governance_id.clone(), Some(5), true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, governance_id.clone(), Some(5), true)
        .await
        .unwrap();

    assert_eq!(owner.get_pending_transfers(1000, 0).await.unwrap().len(), 1);
    assert_eq!(
        bootstrap
            .get_pending_transfers(1000, 0)
            .await
            .unwrap()
            .len(),
        1
    );

    node_new_owner.token.cancel();
    join_all(node_new_owner.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![node_bootstrap.listen_address.clone()],
    }];

    let (node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_new_owner.keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    emit_confirm(
        &bootstrap,
        governance_id.clone(),
        Some("old_owner".to_owned()),
        true,
    )
    .await
    .unwrap();

    let _state = get_subject(&bootstrap, governance_id.clone(), Some(6), true)
        .await
        .unwrap();

    let _state = get_subject(&owner, governance_id.clone(), Some(6), true)
        .await
        .unwrap();

    assert_eq!(owner.get_pending_transfers(1000, 0).await.unwrap().len(), 0);
    assert_eq!(
        bootstrap
            .get_pending_transfers(1000, 0)
            .await
            .unwrap()
            .len(),
        0
    );

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    let fake_node = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    // add new fake member to governance
    let json = json!({
    "members": {
        "add": [
            {
                "name": "AveNode2",
                "key": fake_node
            }
        ]
    }});

    let request_id = emit_fact(&bootstrap, governance_id.clone(), json, false)
        .await
        .unwrap();
    wait_request_state(
        &bootstrap,
        request_id.clone(),
        Some(RequestState::Approval),
    )
    .await
    .unwrap();
    wait_approval_request_registered(
        &bootstrap,
        governance_id.clone(),
        request_id.clone(),
        Some(ApprovalState::Pending),
    )
    .await
    .unwrap();

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    emit_approve(
        &bootstrap,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        true,
    )
    .await
    .unwrap();

    let _state = get_subject(&bootstrap, governance_id.clone(), Some(7), true)
        .await
        .unwrap();

    let _state = get_subject(&owner, governance_id.clone(), Some(7), true)
        .await
        .unwrap();

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    emit_eol(&bootstrap, governance_id.clone(), true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, governance_id.clone(), Some(8), true)
        .await
        .unwrap();

    let _state = get_subject(&owner, governance_id.clone(), Some(8), true)
        .await
        .unwrap();

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    let fake_node = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    // add new fake member to governance
    let json = json!({
    "members": {
        "add": [
            {
                "name": "AveNode1",
                "key": fake_node
            }
        ]
    }});

    assert!(
        emit_fact(&bootstrap, governance_id.clone(), json, true)
            .await
            .is_err()
    );
}

#[test(tokio::test)]
// todos los eventos de un tracker
async fn tracker_life() {
    let (mut nodes, dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let bootstrap = nodes[0].api.clone();
    let owner = &nodes[1].api.clone();

    let governance_id =
        create_and_authorize_governance(owner, vec![&bootstrap]).await;

    // add node bootstrap and ephemeral to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "boot",
                    "key": bootstrap.public_key()
                },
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
                        "boot"
                    ]
                }
            },
            "tracker_schemas": {
                "add": {
                    "issuer": [
                        {
                            "name": "boot",
                            "namespace": []
                        },
                        {
                            "name": "Owner",
                            "namespace": []
                        }
                    ]
                }
            },
            "schema": [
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
                                    "name": "Owner",
                                    "namespace": []
                                },
                                {
                                    "name": "boot",
                                    "namespace": []
                                }
                            ],
                            "creator": [
                                {
                                    "name": "boot",
                                    "namespace": [],
                                    "quantity": "infinity"
                                },
                                {
                                    "name": "Owner",
                                    "namespace": [],
                                    "quantity": "infinity"
                                }
                            ]
                        }

                }
            ]
        }
    });

    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id, ..) =
        create_subject(owner, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    let _state = get_subject(owner, subject_id.clone(), Some(0), true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, subject_id.clone(), Some(0), true)
        .await
        .unwrap();

    nodes[1].token.cancel();
    join_all(nodes[1].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (mut node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(nodes[1].keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(&owner, subject_id.clone(), json.clone(), true)
        .await
        .unwrap();

    let _state = get_subject(&owner, subject_id.clone(), Some(1), true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, subject_id.clone(), Some(1), true)
        .await
        .unwrap();

    node_new_owner.token.cancel();
    join_all(node_new_owner.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (mut node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_new_owner.keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    emit_transfer(
        &owner,
        subject_id.clone(),
        PublicKey::from_str(bootstrap.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();

    let _state = get_subject(&owner, subject_id.clone(), Some(2), true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, subject_id.clone(), Some(2), true)
        .await
        .unwrap();

    node_new_owner.token.cancel();
    join_all(node_new_owner.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (mut node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_new_owner.keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    nodes[0].token.cancel();
    join_all(nodes[0].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(nodes[0].keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    assert_eq!(owner.get_pending_transfers(1000, 0).await.unwrap().len(), 1);
    assert_eq!(
        bootstrap
            .get_pending_transfers(1000, 0)
            .await
            .unwrap()
            .len(),
        1
    );

    emit_reject(&bootstrap, subject_id.clone(), true)
        .await
        .unwrap();

    let _state = get_subject(&owner, subject_id.clone(), Some(3), true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, subject_id.clone(), Some(3), true)
        .await
        .unwrap();

    node_new_owner.token.cancel();
    join_all(node_new_owner.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![node_bootstrap.listen_address.clone()],
    }];

    let (mut node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_new_owner.keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    assert_eq!(owner.get_pending_transfers(1000, 0).await.unwrap().len(), 0);
    assert_eq!(
        bootstrap
            .get_pending_transfers(1000, 0)
            .await
            .unwrap()
            .len(),
        0
    );

    emit_transfer(
        &owner,
        subject_id.clone(),
        PublicKey::from_str(bootstrap.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();

    let _state = get_subject(&owner, subject_id.clone(), Some(4), true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, subject_id.clone(), Some(4), true)
        .await
        .unwrap();

    assert_eq!(owner.get_pending_transfers(1000, 0).await.unwrap().len(), 1);
    assert_eq!(
        bootstrap
            .get_pending_transfers(1000, 0)
            .await
            .unwrap()
            .len(),
        1
    );

    node_new_owner.token.cancel();
    join_all(node_new_owner.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![node_bootstrap.listen_address.clone()],
    }];

    let (node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_new_owner.keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    emit_confirm(&bootstrap, subject_id.clone(), None, true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, subject_id.clone(), Some(5), true)
        .await
        .unwrap();

    let _state = get_subject(&owner, subject_id.clone(), Some(5), true)
        .await
        .unwrap();

    assert_eq!(owner.get_pending_transfers(1000, 0).await.unwrap().len(), 0);
    assert_eq!(
        bootstrap
            .get_pending_transfers(1000, 0)
            .await
            .unwrap()
            .len(),
        0
    );

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    let _request_id = emit_fact(&bootstrap, subject_id.clone(), json, true)
        .await
        .unwrap();

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    let _state = get_subject(&bootstrap, subject_id.clone(), Some(6), true)
        .await
        .unwrap();

    let _state = get_subject(&owner, subject_id.clone(), Some(6), true)
        .await
        .unwrap();

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (mut node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    emit_eol(&bootstrap, subject_id.clone(), true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, subject_id.clone(), Some(7), true)
        .await
        .unwrap();

    let _state = get_subject(&owner, subject_id.clone(), Some(7), true)
        .await
        .unwrap();

    node_bootstrap.token.cancel();
    join_all(node_bootstrap.handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![node_new_owner.listen_address.clone()],
    }];

    let (node_bootstrap, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(node_bootstrap.keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let bootstrap = node_bootstrap.api.clone();
    node_running(&bootstrap).await.unwrap();

    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    assert!(
        emit_fact(&bootstrap, subject_id.clone(), json, true)
            .await
            .is_err()
    );
}

#[test(tokio::test)]
async fn not_node_role() {
    let (mut nodes, dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let bootstrap = nodes[0].api.clone();
    let owner = &nodes[1].api.clone();

    let governance_id =
        create_and_authorize_governance(owner, vec![&bootstrap]).await;

    // add node bootstrap and ephemeral to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "boot",
                    "key": bootstrap.public_key()
                },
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
                        "boot"
                    ]
                }
            },
            "tracker_schemas": {
                "add": {
                    "issuer": [
                        {
                            "name": "boot",
                            "namespace": []
                        },
                        {
                            "name": "Owner",
                            "namespace": []
                        }
                    ]
                }
            },
            "schema": [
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
                                    "name": "Owner",
                                    "namespace": []
                                },
                                {
                                    "name": "boot",
                                    "namespace": []
                                }
                            ],
                            "creator": [
                                {
                                    "name": "boot",
                                    "namespace": [],
                                    "quantity": "infinity"
                                },
                                {
                                    "name": "Owner",
                                    "namespace": [],
                                    "quantity": "infinity"
                                }
                            ]
                        }

                }
            ]
        }
    });

    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id, ..) =
        create_subject(&bootstrap, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    let _state = get_subject(owner, subject_id.clone(), Some(0), true)
        .await
        .unwrap();

    let _state = get_subject(owner, subject_id.clone(), Some(0), true)
        .await
        .unwrap();

    nodes[1].token.cancel();
    join_all(nodes[1].handler.iter_mut()).await;

    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    let request_id =
        emit_fact(&bootstrap, subject_id.clone(), json.clone(), false)
            .await
            .unwrap();

    let _ = wait_request_state(
        &bootstrap,
        request_id.clone(),
        Some(RequestState::RebootTimeOut {
            seconds: 0,
            count: 0,
        }),
    )
    .await
    .unwrap();

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: bootstrap.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (node_new_owner, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(nodes[1].keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let owner = node_new_owner.api.clone();
    node_running(&owner).await.unwrap();

    let _state = get_subject(&owner, subject_id.clone(), Some(1), true)
        .await
        .unwrap();

    let _state = get_subject(&bootstrap, subject_id.clone(), Some(1), true)
        .await
        .unwrap();
}
