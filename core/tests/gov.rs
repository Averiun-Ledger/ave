use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
    sync::atomic::Ordering,
    time::Duration,
};

mod common;

use ave_common::{
    Namespace, SchemaType, ValueWrapper,
    bridge::{
        request::ApprovalStateRes,
        response::{EvalResDB, RequestEventDB},
    },
    identity::{
        DigestIdentifier, PublicKey,
        keys::{Ed25519Signer, KeyPair},
    },
    response::RequestState,
    sink::DataToSinkEvent,
};
use ave_core::Api;
use ave_core::auth::AuthWitness;
use ave_core::governance::data::GovernanceData;
use ave_core::governance::model::{
    CreatorWitness, PolicyGov, PolicySchema, Quorum, RoleCreator,
    RoleGovIssuer, RolesGov, RolesSchema, RolesTrackerSchemas, Schema,
};
use ave_core::governance::witnesses_register::{
    TrackerDeliveryMode, TrackerDeliveryRange,
};
use ave_core::helpers::network::test_faults::{
    FaultAction, FaultDirection, FaultMessage, FaultRule,
};
use ave_core::helpers::network::{ActorMessage, NetworkMessage};
use ave_core::model::event::Ledger;
use ave_core::update::{UpdateSubjectKind, UpdateWitnessOffer};

use ave_network::{ComunicateInfo, NodeType, RoutingNode};
use common::{
    CHANGED_SCHEMA_CONTRACT, CreateNodeConfig, CreateNodesAndConnectionsConfig,
    EXAMPLE_CONTRACT, EXAMPLE_CONTRACT_V2, INVALID_EXAMPLE_CONTRACT,
    assert_governance_properties_eq, create_and_authorize_governance,
    create_nodes_and_connections, create_subject, emit_approve, emit_confirm,
    emit_eol, emit_fact, emit_fact_viewpoints, emit_reject, emit_transfer,
    get_events, get_subject, governance_properties, wait_sink_events,
};
use futures::future::join_all;
use serde_json::json;
use test_log::test;

use crate::common::{
    PORT_COUNTER, create_node, fast_update_sync, get_abort_request,
    node_running, wait_request, wait_request_state,
};

#[test(tokio::test)]
//  Verificar que update protocol actualiza pasivamente la gobernanza, a un testigo.
async fn test_update_protocol() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            always_accept: true,
            is_service: true,
            ..Default::default()
        })
        .await;
    let node1 = nodes[0].api.clone();
    let node2 = nodes[1].api.clone();
    let node3 = nodes[2].api.clone();

    let governance_id =
        create_and_authorize_governance(&node1, vec![&node2]).await;

    let json = json!({
        "roles": {
            "governance": {
                "add": {
                    "witness": [
                        "AveNode3"
                    ]
                }
            },
        },
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": node2.public_key()
                },
                {
                    "name": "AveNode3",
                    "key": node3.public_key()
                }
            ]
        }
    });

    let _request_id = emit_fact(&node1, governance_id.clone(), json, true)
        .await
        .unwrap();

    node2
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(PublicKey::from_str(node1.public_key()).unwrap()),
        )
        .await
        .unwrap();

    node2.update_subject(governance_id.clone()).await.unwrap();

    let _state = get_subject(&node2, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    node3
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(PublicKey::from_str(node1.public_key()).unwrap()),
        )
        .await
        .unwrap();

    node3.update_subject(governance_id.clone()).await.unwrap();

    let _state = get_subject(&node3, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    nodes[1].token.cancel();
    join_all(nodes[1].handler.iter_mut()).await;

    let fake_node = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    // add new fake member to governance
    let json = json!({
    "members": {
        "add": [
            {
                "name": "Fake",
                "key": fake_node
            }
        ]
    }});

    emit_fact(&node1, governance_id.clone(), json, true)
        .await
        .unwrap();

    let _state = get_subject(&node1, governance_id.clone(), Some(2), true)
        .await
        .unwrap();

    let _state = get_subject(&node3, governance_id.clone(), Some(2), true)
        .await
        .unwrap();

    nodes[0].token.cancel();
    join_all(nodes[0].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: node3.peer_id().to_string(),
        address: vec![nodes[2].listen_address.clone()],
    }];

    let (node_new_node2, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address,
        peers,
        always_accept: true,
        is_service: true,
        keys: Some(nodes[1].keys.clone()),
        local_db: Some(_dirs[2].path().to_path_buf()),
        ext_db: Some(_dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let new_node2 = node_new_node2.api.clone();
    node_running(&new_node2).await.unwrap();

    let _state = get_subject(&new_node2, governance_id.clone(), Some(2), false)
        .await
        .unwrap();
}
#[test(tokio::test)]
//  El owner perdió el ledger, se lo pidió a un testigo que no tenía la última versión
// la siguiente request se aborta.
async fn test_approve_invalid_gov_version() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            ..Default::default()
        })
        .await;
    let node1 = nodes[0].api.clone();
    let node2 = nodes[1].api.clone();
    let node3 = nodes[2].api.clone();

    let governance_id =
        create_and_authorize_governance(&node2, vec![&node1, &node3]).await;

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": node1.public_key()
                },
                {
                    "name": "AveNode3",
                    "key": node3.public_key()
                }
            ]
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
        "roles": {
            "governance": {
                "add": {
                    "approver": ["AveNode3"]
                }
            }
        }
    });

    let request_id = emit_fact(&node2, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        &node2,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id,
        true,
    )
    .await
    .unwrap();

    node1
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(PublicKey::from_str(node2.public_key()).unwrap()),
        )
        .await
        .unwrap();

    node1.update_subject(governance_id.clone()).await.unwrap();

    let _state = get_subject(&node1, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    node3
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(PublicKey::from_str(node2.public_key()).unwrap()),
        )
        .await
        .unwrap();

    node3.update_subject(governance_id.clone()).await.unwrap();

    let _state = get_subject(&node3, governance_id.clone(), Some(1), true)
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
                "name": "AveNode4",
                "key": fake_node
            }
        ]
    }});

    let request_id = emit_fact(&node2, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        &node2,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        true,
    )
    .await
    .unwrap();

    emit_approve(
        &node3,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id,
        false,
    )
    .await
    .unwrap();

    let _state = get_subject(&node2, governance_id.clone(), Some(2), true)
        .await
        .unwrap();

    let _state = get_subject(&node1, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    node3.update_subject(governance_id.clone()).await.unwrap();

    let _state = get_subject(&node3, governance_id.clone(), Some(2), true)
        .await
        .unwrap();

    nodes[1].token.cancel();
    join_all(nodes[1].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: node1.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (node_new_node2, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(nodes[1].keys.clone()),
        ..Default::default()
    })
    .await;
    let new_node2 = node_new_node2.api.clone();
    node_running(&new_node2).await.unwrap();

    assert!(
        new_node2
            .get_subject_state(governance_id.clone())
            .await
            .is_err()
    );

    new_node2
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(PublicKey::from_str(node1.public_key()).unwrap()),
        )
        .await
        .unwrap();

    new_node2
        .update_subject(governance_id.clone())
        .await
        .unwrap();

    let _state = get_subject(&new_node2, governance_id.clone(), Some(1), true)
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
                "name": "AveNode5",
                "key": fake_node
            }
        ]
    }});

    let request_id = emit_fact(&new_node2, governance_id.clone(), json, false)
        .await
        .unwrap();

    wait_request_state(
        &new_node2,
        request_id.clone(),
        Some(RequestState::Abort {
            subject_id: String::default(),
            who: String::default(),
            sn: None,
            error: String::default(),
        }),
    )
    .await
    .unwrap();

    let aborts =
        get_abort_request(&new_node2, governance_id.clone(), request_id)
            .await
            .unwrap();

    assert_eq!(aborts.events.len(), 1);
    assert_eq!(
        aborts.events[0].error,
        "Abort approval, governance update is required by signer: local=2, request=1"
    );

    new_node2
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(PublicKey::from_str(node3.public_key()).unwrap()),
        )
        .await
        .unwrap();

    new_node2
        .update_subject(governance_id.clone())
        .await
        .unwrap();

    let _state = get_subject(&new_node2, governance_id.clone(), Some(2), true)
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
                "name": "AveNode5",
                "key": fake_node
            }
        ]
    }});

    let request_id = emit_fact(&new_node2, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        &new_node2,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        true,
    )
    .await
    .unwrap();

    emit_approve(
        &node3,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id,
        false,
    )
    .await
    .unwrap();

    let _state = get_subject(&new_node2, governance_id.clone(), Some(3), true)
        .await
        .unwrap();
}
#[test(tokio::test)]
// El el init state es invalido, se aborata la request
async fn test_invalid_init_state() {
    //  Ephemeral -> Bootstrap ≤- Addressable
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let node = &nodes[0].api;

    let governance_id = create_and_authorize_governance(node, vec![]).await;

    // add node bootstrap and ephemeral to governance
    let json = json!({
        "schemas": {
            "add": [
                {
                    "id": "Example",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                    }
                }
            ]
        },
    });

    emit_fact(node, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state = get_subject(node, governance_id.clone(), None, true)
        .await
        .unwrap();

    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, node.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, node.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_governance_properties_eq(
        state.properties,
        GovernanceData {
            version: 0,
            members: BTreeMap::from([(
                "Owner".to_owned(),
                PublicKey::from_str(node.public_key()).unwrap(),
            )]),
            roles_gov: RolesGov {
                approver: BTreeSet::from(["Owner".to_owned()]),
                evaluator: BTreeSet::from(["Owner".to_owned()]),
                validator: BTreeSet::from(["Owner".to_owned()]),
                witness: BTreeSet::from(["Owner".to_owned()]),
                issuer: RoleGovIssuer {
                    signers: BTreeSet::from(["Owner".to_owned()]),
                    any: false,
                },
                compiler: BTreeSet::from(["Owner".to_owned()]),
            },
            policies_gov: PolicyGov {
                approve: Quorum::Majority,
                evaluate: Quorum::Majority,
                validate: Quorum::Majority,
                compile: Quorum::Majority,
            },
            schemas: BTreeMap::new(),
            roles_schema: BTreeMap::new(),
            roles_tracker_schemas: RolesTrackerSchemas::default(),
            toolchain: GovernanceData::default().toolchain,
            policies_schema: BTreeMap::new(),
        },
    );
}
#[test(tokio::test)]
//  Verificar que se puede crear una gobernanza, sujeto y emitir un evento además de recibir la copia
async fn test_governance_and_subject_copy_with_approve() {
    // Bootstrap ≤- Addressable
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            ..Default::default()
        })
        .await;
    let node1 = &nodes[0].api;
    let node2 = &nodes[1].api;

    let governance_id =
        create_and_authorize_governance(node1, vec![node2]).await;

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": node2.public_key()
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
                        "AveNode2"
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
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ],
                            "creator": [
                                {
                                    "name": "AveNode2",
                                    "namespace": [],
                                    "quantity": 2
                                }
                            ],
                            "issuer": [
                                {
                                    "name": "AveNode2",
                                    "namespace": []
                                }
                            ]
                        }

                }
            ]
        }
    });

    let request_id = emit_fact(node1, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        node1,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id,
        true,
    )
    .await
    .unwrap();
    get_subject(node1, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    node2.update_subject(governance_id.clone()).await.unwrap();
    get_subject(node2, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    let (subject_id, ..) =
        create_subject(node2, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(node2, subject_id.clone(), json, true)
        .await
        .unwrap();

    for i in 0..9 {
        let json = json!({
            "ModTwo": {
                "data": i + 1,
            }
        });

        emit_fact(node2, subject_id.clone(), json, false)
            .await
            .unwrap();
    }

    let json = json!({
        "ModTwo": {
            "data": 9 + 1,
        }
    });

    emit_fact(node2, subject_id.clone(), json, true)
        .await
        .unwrap();

    let events = node2
        .get_first_or_end_events(
            subject_id.clone(),
            Some(11),
            Some(false),
            None,
        )
        .await
        .unwrap();

    assert_eq!(events.len(), 11);

    let state = get_subject(node1, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, node2.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, node2.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 11);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 10
        })
    );

    let state = get_subject(node2, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, node2.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, node2.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 11);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 10
        })
    );
}
#[test(tokio::test)]
// Caso de uso básico 1 bootstrap (intermediario), 1 ephemeral(issuer de subject),
// 1 addressable(owner de la gobernanza)
async fn test_basic_use_case_1b_1e_1a() {
    //  Ephemeral -> Bootstrap ≤- Addressable
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            ephemeral: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let bootstrap = &nodes[0].api;
    let addressable = &nodes[1].api;
    let ephimeral = &nodes[2].api;

    let governance_id = create_and_authorize_governance(
        addressable,
        vec![bootstrap, ephimeral],
    )
    .await;

    // add node bootstrap and ephemeral to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": bootstrap.public_key()
                },
                {
                    "name": "AveNode3",
                    "key": ephimeral.public_key()
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "witness": ["AveNode2", "AveNode3"],
                }
            }
        }
    });

    emit_fact(addressable, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state = get_subject(addressable, governance_id.clone(), None, true)
        .await
        .unwrap();

    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, addressable.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, addressable.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    let expected = GovernanceData {
        version: 1,
        members: BTreeMap::from([
            (
                "AveNode2".to_owned(),
                PublicKey::from_str(bootstrap.public_key()).unwrap(),
            ),
            (
                "AveNode3".to_owned(),
                PublicKey::from_str(ephimeral.public_key()).unwrap(),
            ),
            (
                "Owner".to_owned(),
                PublicKey::from_str(addressable.public_key()).unwrap(),
            ),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from(["Owner".to_owned()]),
            evaluator: BTreeSet::from(["Owner".to_owned()]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from([
                "AveNode2".to_owned(),
                "AveNode3".to_owned(),
                "Owner".to_owned(),
            ]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from(["Owner".to_owned()]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Majority,
            evaluate: Quorum::Majority,
            validate: Quorum::Majority,
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };
    assert_governance_properties_eq(state.properties, expected.clone());

    let state = get_subject(bootstrap, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, addressable.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, addressable.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_governance_properties_eq(state.properties, expected.clone());

    ephimeral
        .update_subject(governance_id.clone())
        .await
        .unwrap();

    let state = get_subject(ephimeral, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, addressable.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, addressable.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_governance_properties_eq(state.properties, expected);
}
#[test(tokio::test)]
async fn test_many_schema_in_one_governance() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner_governance = &nodes[0].api;

    let governance_id =
        create_and_authorize_governance(owner_governance, vec![]).await;

    let json = json!({
        "schemas": {
            "add": [
                {
                    "id": "Example1",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                        "three": 0
                    }
                },
                {
                    "id": "Example2",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                        "three": 0
                    }
                },
                {
                    "id": "Example3",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                        "three": 0
                    }
                }
            ]
        },
    });
    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, governance_id.clone(), None, true)
            .await
            .unwrap();

    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    let expected = GovernanceData {
        version: 1,
        members: BTreeMap::from([(
            "Owner".to_owned(),
            PublicKey::from_str(owner_governance.public_key()).unwrap(),
        )]),
        roles_gov: RolesGov {
            approver: BTreeSet::from(["Owner".to_owned()]),
            evaluator: BTreeSet::from(["Owner".to_owned()]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from(["Owner".to_owned()]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from(["Owner".to_owned()]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Majority,
            evaluate: Quorum::Majority,
            validate: Quorum::Majority,
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::from([
            (
                SchemaType::Type("Example1".to_owned()),
                Schema {
                    contract: EXAMPLE_CONTRACT.to_owned(),
                    initial_value: ValueWrapper(
                        json!({"one": 0, "two": 0, "three": 0}),
                    ),
                    viewpoints: BTreeSet::new(),
                },
            ),
            (
                SchemaType::Type("Example2".to_owned()),
                Schema {
                    contract: EXAMPLE_CONTRACT.to_owned(),
                    initial_value: ValueWrapper(
                        json!({"one": 0, "two": 0, "three": 0}),
                    ),
                    viewpoints: BTreeSet::new(),
                },
            ),
            (
                SchemaType::Type("Example3".to_owned()),
                Schema {
                    contract: EXAMPLE_CONTRACT.to_owned(),
                    initial_value: ValueWrapper(
                        json!({"one": 0, "two": 0, "three": 0}),
                    ),
                    viewpoints: BTreeSet::new(),
                },
            ),
        ]),
        roles_schema: BTreeMap::from([
            (
                SchemaType::Type("Example1".to_owned()),
                RolesSchema::default(),
            ),
            (
                SchemaType::Type("Example2".to_owned()),
                RolesSchema::default(),
            ),
            (
                SchemaType::Type("Example3".to_owned()),
                RolesSchema::default(),
            ),
        ]),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::from([
            (
                SchemaType::Type("Example1".to_owned()),
                PolicySchema {
                    evaluate: Quorum::Majority,
                    validate: Quorum::Majority,
                },
            ),
            (
                SchemaType::Type("Example2".to_owned()),
                PolicySchema {
                    evaluate: Quorum::Majority,
                    validate: Quorum::Majority,
                },
            ),
            (
                SchemaType::Type("Example3".to_owned()),
                PolicySchema {
                    evaluate: Quorum::Majority,
                    validate: Quorum::Majority,
                },
            ),
        ]),
    };
    assert_governance_properties_eq(state.properties, expected);
}
#[test(tokio::test)]
// Testear la transferencia de gobernanza
async fn test_transfer_event_governance_1() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let future_owner = &nodes[0].api;
    let owner_governance = &nodes[1].api;

    let governance_id =
        create_and_authorize_governance(owner_governance, vec![future_owner])
            .await;
    // add member to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": future_owner.public_key()
                }
            ]
        },
            "roles": {
                "governance": {
                    "add": {
                        "witness": ["AveNode1"],
                        "compiler": ["AveNode1"],
                    }
                }
            }
    });
    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    emit_transfer(
        owner_governance,
        governance_id.clone(),
        PublicKey::from_str(future_owner.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();

    // Confirm transfer event
    emit_confirm(future_owner, governance_id.clone(), None, true)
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
                "name": "AveNode2",
                "key": fake_node
            }
        ]
    }});

    emit_fact(future_owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state = get_subject(future_owner, governance_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, future_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 4);
    let expected = GovernanceData {
        version: 4,
        members: BTreeMap::from([
            (
                "AveNode2".to_owned(),
                PublicKey::from_str(&fake_node).unwrap(),
            ),
            (
                "Owner".to_owned(),
                PublicKey::from_str(future_owner.public_key()).unwrap(),
            ),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from(["Owner".to_owned()]),
            evaluator: BTreeSet::from(["Owner".to_owned()]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from(["Owner".to_owned()]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from(["Owner".to_owned()]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Majority,
            evaluate: Quorum::Majority,
            validate: Quorum::Majority,
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };
    assert_governance_properties_eq(state.properties, expected);

    let state =
        get_subject(owner_governance, governance_id.clone(), None, true)
            .await
            .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, Some(future_owner.public_key().to_string()));
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    let expected = GovernanceData {
        version: 2,
        members: BTreeMap::from([
            (
                "AveNode1".to_owned(),
                PublicKey::from_str(future_owner.public_key()).unwrap(),
            ),
            (
                "Owner".to_owned(),
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from(["Owner".to_owned()]),
            evaluator: BTreeSet::from(["Owner".to_owned()]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from([
                "AveNode1".to_owned(),
                "Owner".to_owned(),
            ]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from([
                "AveNode1".to_owned(),
                "Owner".to_owned(),
            ]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Majority,
            evaluate: Quorum::Majority,
            validate: Quorum::Majority,
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };
    assert_governance_properties_eq(state.properties, expected);
}
/// Bounded poll for a governance owner change: an unreachable confirm
/// must fail the test instead of hanging it forever.
async fn wait_gov_owner(
    node: &Api,
    governance_id: DigestIdentifier,
    expected_owner: String,
    max_secs: u64,
) {
    for _ in 0..(max_secs * 10 / 3) {
        if let Ok(state) = node.get_subject_state(governance_id.clone()).await
            && state.owner == expected_owner
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    panic!(
        "timeout waiting for governance {governance_id} owner {expected_owner}"
    );
}
#[test(tokio::test)]
// Transferencia donde un tercer nodo es el único validador continuo:
// tras el transfer el tercer nodo sigue validando pero la clave del
// owner cambió, así que su worker tiene que aprender la nueva clave
// para aceptar el confirm. El confirm solo commitea si el tercer nodo
// lo valida (quórum 2 de 2 junto al nuevo owner).
async fn test_transfer_confirm_with_third_party_validator() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let old_owner = &nodes[0].api;
    let new_owner = &nodes[1].api;
    let third = &nodes[2].api;

    let governance_id =
        create_and_authorize_governance(old_owner, vec![new_owner, third])
            .await;
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "NewOwner",
                    "key": new_owner.public_key()
                },
                {
                    "name": "Third",
                    "key": third.public_key()
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "witness": ["NewOwner", "Third"],
                    "validator": ["Third"]
                }
            }
        }
    });
    emit_fact(old_owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    // The third node validates the transfer together with the old
    // owner: its worker still expects the old owner key here.
    emit_transfer(
        old_owner,
        governance_id.clone(),
        PublicKey::from_str(new_owner.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();

    // The confirm is signed by the new owner: without the key update
    // the third node drops it and the ownership never changes.
    emit_confirm(new_owner, governance_id.clone(), None, false)
        .await
        .unwrap();
    wait_gov_owner(
        new_owner,
        governance_id.clone(),
        new_owner.public_key().to_string(),
        60,
    )
    .await;

    let state = get_subject(new_owner, governance_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.owner, new_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert!(state.active);
}
#[test(tokio::test)]
// Testear la transferencia de gobernanza, pero el owner se queda como miembro
async fn test_transfer_event_governance_2() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let future_owner = &nodes[0].api;
    let owner_governance = &nodes[1].api;

    let governance_id =
        create_and_authorize_governance(owner_governance, vec![future_owner])
            .await;

    // Auth governance in old owner, in future he will be a normal member and need auth governance for receive a ledger copy.
    owner_governance
        .authorize_governance(governance_id.clone(), AuthWitness::None)
        .await
        .unwrap();
    // add member to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": future_owner.public_key()
                }
            ]
        },
            "roles": {
                "governance": {
                    "add": {
                        "witness": ["AveNode1"],
                        "compiler": ["AveNode1"],
                    }
                }
            }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    emit_transfer(
        owner_governance,
        governance_id.clone(),
        PublicKey::from_str(future_owner.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();

    let transfer_data = owner_governance
        .get_pending_transfers(1000, 0)
        .await
        .unwrap();
    assert_eq!(
        transfer_data[0].actual_owner.to_string(),
        owner_governance.public_key()
    );
    assert_eq!(
        transfer_data[0].new_owner.to_string(),
        future_owner.public_key()
    );
    assert_eq!(transfer_data[0].subject_id, governance_id);

    let transfer_data =
        future_owner.get_pending_transfers(1000, 0).await.unwrap();
    assert_eq!(
        transfer_data[0].actual_owner.to_string(),
        owner_governance.public_key()
    );
    assert_eq!(
        transfer_data[0].new_owner.to_string(),
        future_owner.public_key()
    );
    assert_eq!(transfer_data[0].subject_id, governance_id);

    // Confirm transfer event
    emit_confirm(
        future_owner,
        governance_id.clone(),
        Some("AveNode_Old".to_owned()),
        true,
    )
    .await
    .unwrap();

    let transfer_data = owner_governance
        .get_pending_transfers(1000, 0)
        .await
        .unwrap();
    assert!(transfer_data.is_empty());

    let transfer_data =
        future_owner.get_pending_transfers(1000, 0).await.unwrap();
    assert!(transfer_data.is_empty());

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
        }
    });

    emit_fact(future_owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state = get_subject(future_owner, governance_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, future_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 4);
    let expected = GovernanceData {
        version: 4,
        members: BTreeMap::from([
            (
                "AveNode2".to_owned(),
                PublicKey::from_str(&fake_node).unwrap(),
            ),
            (
                "AveNode_Old".to_owned(),
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
            (
                "Owner".to_owned(),
                PublicKey::from_str(future_owner.public_key()).unwrap(),
            ),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from(["Owner".to_owned()]),
            evaluator: BTreeSet::from(["Owner".to_owned()]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from([
                "AveNode_Old".to_owned(),
                "Owner".to_owned(),
            ]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from(["Owner".to_owned()]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Majority,
            evaluate: Quorum::Majority,
            validate: Quorum::Majority,
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };
    assert_governance_properties_eq(state.properties, expected.clone());

    let state =
        get_subject(owner_governance, governance_id.clone(), None, true)
            .await
            .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, future_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 4);
    assert_governance_properties_eq(state.properties, expected);
}
#[test(tokio::test)]
async fn test_governance_fail_approve() {
    // Bootstrap ≤- Addressable
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            ..Default::default()
        })
        .await;
    let node1 = &nodes[0].api;

    let governance_id = create_and_authorize_governance(node1, vec![]).await;

    let fake_node = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": fake_node
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "witness": ["AveNode1"],
                }
            }
        }
    });

    let request_id = emit_fact(node1, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        node1,
        governance_id.clone(),
        ApprovalStateRes::Rejected,
        request_id,
        true,
    )
    .await
    .unwrap();

    let state = get_subject(node1, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, node1.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, node1.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_governance_properties_eq(
        state.properties,
        GovernanceData {
            version: 0,
            members: BTreeMap::from([(
                "Owner".to_owned(),
                PublicKey::from_str(node1.public_key()).unwrap(),
            )]),
            roles_gov: RolesGov {
                approver: BTreeSet::from(["Owner".to_owned()]),
                evaluator: BTreeSet::from(["Owner".to_owned()]),
                validator: BTreeSet::from(["Owner".to_owned()]),
                witness: BTreeSet::from(["Owner".to_owned()]),
                issuer: RoleGovIssuer {
                    signers: BTreeSet::from(["Owner".to_owned()]),
                    any: false,
                },
                compiler: BTreeSet::from(["Owner".to_owned()]),
            },
            policies_gov: PolicyGov {
                approve: Quorum::Majority,
                evaluate: Quorum::Majority,
                validate: Quorum::Majority,
                compile: Quorum::Majority,
            },
            schemas: BTreeMap::new(),
            roles_schema: BTreeMap::new(),
            roles_tracker_schemas: RolesTrackerSchemas::default(),
            toolchain: GovernanceData::default().toolchain,
            policies_schema: BTreeMap::new(),
        },
    );
}
#[test(tokio::test)]
// A rejected governance fact commits to the ledger but must not touch
// properties or registers: what failed only leaves its ledger record.
// A later approved fact proves the apply path still advances.
async fn test_failed_fact_writes_no_registers() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            ..Default::default()
        })
        .await;
    let node1 = &nodes[0].api;

    let governance_id = create_and_authorize_governance(node1, vec![]).await;

    let owner_key = PublicKey::from_str(node1.public_key()).unwrap();
    let evaluators = node1
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert_eq!(evaluators, vec![owner_key.clone()]);

    let fake_key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": fake_key.clone()
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "evaluator": ["AveNode1"],
                }
            }
        }
    });

    let request_id = emit_fact(node1, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        node1,
        governance_id.clone(),
        ApprovalStateRes::Rejected,
        request_id,
        true,
    )
    .await
    .unwrap();

    // Ledger record exists, properties untouched.
    let state = get_subject(node1, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 1);
    assert_eq!(state.owner, node1.public_key());
    assert_governance_properties_eq(
        state.properties,
        GovernanceData {
            version: 0,
            members: BTreeMap::from([("Owner".to_owned(), owner_key.clone())]),
            roles_gov: RolesGov {
                approver: BTreeSet::from(["Owner".to_owned()]),
                evaluator: BTreeSet::from(["Owner".to_owned()]),
                validator: BTreeSet::from(["Owner".to_owned()]),
                witness: BTreeSet::from(["Owner".to_owned()]),
                issuer: RoleGovIssuer {
                    signers: BTreeSet::from(["Owner".to_owned()]),
                    any: false,
                },
                compiler: BTreeSet::from(["Owner".to_owned()]),
            },
            policies_gov: PolicyGov {
                approve: Quorum::Majority,
                evaluate: Quorum::Majority,
                validate: Quorum::Majority,
                compile: Quorum::Majority,
            },
            schemas: BTreeMap::new(),
            roles_schema: BTreeMap::new(),
            roles_tracker_schemas: RolesTrackerSchemas::default(),
            toolchain: GovernanceData::default().toolchain,
            policies_schema: BTreeMap::new(),
        },
    );

    // Registers untouched: the rejected grant never landed.
    let evaluators = node1
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert_eq!(evaluators, vec![owner_key.clone()]);

    // An approved follow-up still applies and advances markers.
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": fake_key
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "evaluator": ["AveNode1"],
                }
            }
        }
    });

    let request_id_followup =
        emit_fact(node1, governance_id.clone(), json, false)
            .await
            .unwrap();

    emit_approve(
        node1,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id_followup,
        true,
    )
    .await
    .unwrap();

    let state = get_subject(node1, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 2);
    assert_eq!(governance_properties(state.properties).version, 1);

    let evaluators = node1
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert!(evaluators.contains(&owner_key));
    assert!(evaluators.contains(&PublicKey::from_str(&fake_key).unwrap()));

    node_running(node1).await.unwrap();
}
#[test(tokio::test)]
// Varios approvers y todos dicen que sí, se cumple el quorum.
async fn test_governance_manual_many_approvers() {
    // Bootstrap ≤- Addressable
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            ..Default::default()
        })
        .await;
    let owner = &nodes[0].api;
    let approver_1 = &nodes[1].api;
    let approver_2 = &nodes[2].api;

    let governance_id =
        create_and_authorize_governance(owner, vec![approver_1, approver_2])
            .await;

    let json = json!({
        "policies": {
            "governance": {
                "change": {
                    "approve": {
                        "fixed": 100
                    }
                }
            }
        },
        "roles": {
            "governance": {
                "add": {
                    "witness": ["Approver1", "Approver2"],
                    "approver": ["Approver1", "Approver2"]
                }
            }
        },
        "members": {
            "add": [
                {
                    "name": "Approver1",
                    "key": approver_1.public_key()
                },
                {
                    "name": "Approver2",
                    "key": approver_2.public_key()
                }
            ]
        }
    });

    let request_id = emit_fact(owner, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        owner,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id,
        true,
    )
    .await
    .unwrap();

    let fake_node = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": fake_node
                }
            ]
        }
    });

    let request_id = emit_fact(owner, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        owner,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        true,
    )
    .await
    .unwrap();

    emit_approve(
        approver_1,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        false,
    )
    .await
    .unwrap();

    emit_approve(
        approver_2,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        false,
    )
    .await
    .unwrap();

    let expected = GovernanceData {
        version: 2,
        members: BTreeMap::from([
            (
                "Approver1".to_owned(),
                PublicKey::from_str(approver_1.public_key()).unwrap(),
            ),
            (
                "Approver2".to_owned(),
                PublicKey::from_str(approver_2.public_key()).unwrap(),
            ),
            (
                "AveNode1".to_owned(),
                PublicKey::from_str(&fake_node).unwrap(),
            ),
            (
                "Owner".to_owned(),
                PublicKey::from_str(owner.public_key()).unwrap(),
            ),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from([
                "Approver1".to_owned(),
                "Approver2".to_owned(),
                "Owner".to_owned(),
            ]),
            evaluator: BTreeSet::from(["Owner".to_owned()]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from([
                "Approver1".to_owned(),
                "Approver2".to_owned(),
                "Owner".to_owned(),
            ]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from(["Owner".to_owned()]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Fixed(100),
            evaluate: Quorum::Majority,
            validate: Quorum::Majority,
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };

    let state = get_subject(owner, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected.clone());
    let state = get_subject(approver_1, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected.clone());
    let state = get_subject(approver_2, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected);
}
#[test(tokio::test)]
// Varios approvers y todos dicen que sí, se cumple el quorum. de forma automática.
async fn test_governance_auto_many_approvers() {
    // Bootstrap ≤- Addressable
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = &nodes[0].api;
    let approver_1 = &nodes[1].api;
    let approver_2 = &nodes[2].api;

    let governance_id =
        create_and_authorize_governance(owner, vec![approver_1, approver_2])
            .await;

    let json = json!({
        "policies": {
            "governance": {
                "change": {
                    "approve": {
                        "fixed": 100
                    }
                }
            }
        },
        "roles": {
            "governance": {
                "add": {
                    "witness": ["Approver1", "Approver2"],
                    "approver": ["Approver1", "Approver2"]
                }
            }
        },
        "members": {
            "add": [
                {
                    "name": "Approver1",
                    "key": approver_1.public_key()
                },
                {
                    "name": "Approver2",
                    "key": approver_2.public_key()
                }
            ]
        }
    });

    let request_id = emit_fact(owner, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        owner,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id,
        true,
    )
    .await
    .unwrap();

    let fake_node = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": fake_node
                }
            ]
        }
    });

    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    let expected = GovernanceData {
        version: 2,
        members: BTreeMap::from([
            (
                "Approver1".to_owned(),
                PublicKey::from_str(approver_1.public_key()).unwrap(),
            ),
            (
                "Approver2".to_owned(),
                PublicKey::from_str(approver_2.public_key()).unwrap(),
            ),
            (
                "AveNode1".to_owned(),
                PublicKey::from_str(&fake_node).unwrap(),
            ),
            (
                "Owner".to_owned(),
                PublicKey::from_str(owner.public_key()).unwrap(),
            ),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from([
                "Approver1".to_owned(),
                "Approver2".to_owned(),
                "Owner".to_owned(),
            ]),
            evaluator: BTreeSet::from(["Owner".to_owned()]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from([
                "Approver1".to_owned(),
                "Approver2".to_owned(),
                "Owner".to_owned(),
            ]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from(["Owner".to_owned()]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Fixed(100),
            evaluate: Quorum::Majority,
            validate: Quorum::Majority,
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };

    let state = get_subject(owner, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected.clone());
    let state = get_subject(approver_1, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected.clone());
    let state = get_subject(approver_2, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected);
}
#[test(tokio::test)]
// Varios approvers pero uno dice que no y el quorum no se cumple.
async fn test_governance_not_quorum_many_approvers() {
    // Bootstrap ≤- Addressable
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            ..Default::default()
        })
        .await;
    let owner = &nodes[0].api;
    let approver_1 = &nodes[1].api;
    let approver_2 = &nodes[2].api;

    let governance_id =
        create_and_authorize_governance(owner, vec![approver_1, approver_2])
            .await;

    let json = json!({
        "policies": {
            "governance": {
                "change": {
                    "approve": {
                        "fixed": 100
                    }
                }
            }
        },
        "roles": {
            "governance": {
                "add": {
                    "approver": ["Approver1", "Approver2"],
                    "witness": ["Approver1", "Approver2"]
                }
            }
        },
        "members": {
            "add": [
                {
                    "name": "Approver1",
                    "key": approver_1.public_key()
                },
                {
                    "name": "Approver2",
                    "key": approver_2.public_key()
                }
            ]
        }
    });

    let request_id = emit_fact(owner, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        owner,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id,
        true,
    )
    .await
    .unwrap();

    let fake_node = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": fake_node
                }
            ]
        }
    });

    let request_id = emit_fact(owner, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        owner,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        true,
    )
    .await
    .unwrap();

    emit_approve(
        approver_1,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        false,
    )
    .await
    .unwrap();

    emit_approve(
        approver_2,
        governance_id.clone(),
        ApprovalStateRes::Rejected,
        request_id.clone(),
        false,
    )
    .await
    .unwrap();

    let expected = GovernanceData {
        version: 1,
        members: BTreeMap::from([
            (
                "Approver1".to_owned(),
                PublicKey::from_str(approver_1.public_key()).unwrap(),
            ),
            (
                "Approver2".to_owned(),
                PublicKey::from_str(approver_2.public_key()).unwrap(),
            ),
            (
                "Owner".to_owned(),
                PublicKey::from_str(owner.public_key()).unwrap(),
            ),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from([
                "Approver1".to_owned(),
                "Approver2".to_owned(),
                "Owner".to_owned(),
            ]),
            evaluator: BTreeSet::from(["Owner".to_owned()]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from([
                "Approver1".to_owned(),
                "Approver2".to_owned(),
                "Owner".to_owned(),
            ]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from(["Owner".to_owned()]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Fixed(100),
            evaluate: Quorum::Majority,
            validate: Quorum::Majority,
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };

    let state = get_subject(owner, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected.clone());
    let state = get_subject(approver_1, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected.clone());
    let state = get_subject(approver_2, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected);
}
#[test(tokio::test)]
// Se añade un evaluador, se evalua, se le elimina y se vuelve a evaluar.
async fn test_change_roles_gov() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let eval_node = &nodes[0].api;
    let owner_governance = &nodes[1].api;

    let governance_id =
        create_and_authorize_governance(owner_governance, vec![eval_node])
            .await;
    // add member to governance
    let json: serde_json::Value = json!({
    "roles": {
        "governance": {
            "add": {
                "witness": ["AveNode1"],
                "evaluator": ["AveNode1"],
                "validator": ["AveNode1"],
                "compiler": ["AveNode1"]
            }
        }
    },
    "members": {
        "add": [
            {
                "name": "AveNode1",
                "key": eval_node.public_key()
            }
        ]
    }});

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let fake_node_1 = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let json = json!({
    "members": {
        "add": [
            {
                "name": "AveNode2",
                "key": fake_node_1
            }
        ]
    },
    "roles": {
        "governance": {
            "add": {
                "compiler": ["AveNode2"]
            }
        }
    }});

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let expected = GovernanceData {
        version: 2,
        members: BTreeMap::from([
            (
                "AveNode1".to_owned(),
                PublicKey::from_str(eval_node.public_key()).unwrap(),
            ),
            (
                "AveNode2".to_owned(),
                PublicKey::from_str(&fake_node_1).unwrap(),
            ),
            (
                "Owner".to_owned(),
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from(["Owner".to_owned()]),
            evaluator: BTreeSet::from([
                "AveNode1".to_owned(),
                "Owner".to_owned(),
            ]),
            validator: BTreeSet::from([
                "AveNode1".to_owned(),
                "Owner".to_owned(),
            ]),
            witness: BTreeSet::from([
                "AveNode1".to_owned(),
                "Owner".to_owned(),
            ]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from([
                "AveNode1".to_owned(),
                "AveNode2".to_owned(),
                "Owner".to_owned(),
            ]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Majority,
            evaluate: Quorum::Majority,
            validate: Quorum::Majority,
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(2), true)
            .await
            .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected.clone());
    let state = get_subject(eval_node, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected);

    let json = json!({
    "roles": {
        "governance": {
            "remove": {
                "evaluator": ["AveNode1"],
                "validator": ["AveNode1"],
                "compiler": ["AveNode1"]
            }
        }
    }});

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let expected = GovernanceData {
        version: 3,
        members: BTreeMap::from([
            (
                "AveNode1".to_owned(),
                PublicKey::from_str(eval_node.public_key()).unwrap(),
            ),
            (
                "AveNode2".to_owned(),
                PublicKey::from_str(&fake_node_1).unwrap(),
            ),
            (
                "Owner".to_owned(),
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from(["Owner".to_owned()]),
            evaluator: BTreeSet::from(["Owner".to_owned()]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from([
                "AveNode1".to_owned(),
                "Owner".to_owned(),
            ]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from([
                "AveNode2".to_owned(),
                "Owner".to_owned(),
            ]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Majority,
            evaluate: Quorum::Majority,
            validate: Quorum::Majority,
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(3), true)
            .await
            .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 3);
    assert_governance_properties_eq(state.properties, expected.clone());
    let state = get_subject(eval_node, governance_id.clone(), Some(3), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 3);
    assert_governance_properties_eq(state.properties, expected);

    let fake_node_2 = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode3",
                    "key": fake_node_2
                }
            ]
    }});

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let expected = GovernanceData {
        version: 4,
        members: BTreeMap::from([
            (
                "AveNode1".to_owned(),
                PublicKey::from_str(eval_node.public_key()).unwrap(),
            ),
            (
                "AveNode2".to_owned(),
                PublicKey::from_str(&fake_node_1).unwrap(),
            ),
            (
                "AveNode3".to_owned(),
                PublicKey::from_str(&fake_node_2).unwrap(),
            ),
            (
                "Owner".to_owned(),
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from(["Owner".to_owned()]),
            evaluator: BTreeSet::from(["Owner".to_owned()]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from([
                "AveNode1".to_owned(),
                "Owner".to_owned(),
            ]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from([
                "AveNode2".to_owned(),
                "Owner".to_owned(),
            ]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Majority,
            evaluate: Quorum::Majority,
            validate: Quorum::Majority,
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(4), true)
            .await
            .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 4);
    assert_governance_properties_eq(state.properties, expected.clone());
    let state = get_subject(eval_node, governance_id.clone(), Some(4), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 4);
    assert_governance_properties_eq(state.properties, expected);

    // SN 5 (fallido): quitar el rol compiler al Owner está protegido por
    // check_basic_gov, como el resto de roles básicos.
    let json = json!({
    "roles": {
        "governance": {
            "remove": {
                "compiler": ["Owner"]
            }
        }
    }});

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // SN 6 (fallido): dar el rol compiler a un miembro que no existe.
    let json = json!({
    "roles": {
        "governance": {
            "add": {
                "compiler": ["NotAMember"]
            }
        }
    }});

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // SN 7 (fallido): dar el rol compiler a AveNode2, que ya lo tiene.
    let json = json!({
    "roles": {
        "governance": {
            "add": {
                "compiler": ["AveNode2"]
            }
        }
    }});

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // SN 8 (fallido): quitar el rol compiler a AveNode1, que ya no lo
    // tiene (se le quitó en el SN 3).
    let json = json!({
    "roles": {
        "governance": {
            "remove": {
                "compiler": ["AveNode1"]
            }
        }
    }});

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // Los cuatro eventos commitean como fallidos: el sn avanza pero las
    // propiedades no cambian (compiler sigue siendo {AveNode2, Owner}).
    let state =
        get_subject(owner_governance, governance_id.clone(), Some(8), true)
            .await
            .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 4);
    assert_eq!(
        properties.roles_gov.compiler,
        BTreeSet::from(["AveNode2".to_owned(), "Owner".to_owned()])
    );

    // SN 9: se elimina al MIEMBRO AveNode2 (sin evento de roles). La
    // cascada de borrado (remove_member_role) debe quitarlo también del
    // rol compiler.
    let json = json!({
    "members": {
        "remove": ["AveNode2"]
    }});

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(9), true)
            .await
            .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 5);
    assert!(!properties.members.contains_key("AveNode2"));
    assert_eq!(
        properties.roles_gov.compiler,
        BTreeSet::from(["Owner".to_owned()])
    );

    // SN 10: se devuelve el rol compiler a AveNode1 (nodo real). A partir
    // de aquí el quórum de compile Majority exige el 2/2: Owner compila
    // en local y AveNode1 por red.
    let json = json!({
    "roles": {
        "governance": {
            "add": {
                "compiler": ["AveNode1"]
            }
        }
    }});

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(10), true)
            .await
            .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 6);
    assert_eq!(
        properties.roles_gov.compiler,
        BTreeSet::from(["AveNode1".to_owned(), "Owner".to_owned()])
    );

    // Se sincroniza a AveNode1 antes de emitir: los siguientes facts
    // exigen su compile remoto contra la gov_version actual, y la
    // distribución a testigos no forma parte del ciclo de la request.
    get_subject(eval_node, governance_id.clone(), Some(10), true)
        .await
        .unwrap();

    // SN 11: se añade un schema con contrato. La fase compile exige el
    // 2/2, así que AveNode1 compila por red; el commit también en
    // AveNode1 (testigo de la gov) prueba que aplica el evento con la
    // evidencia de compilación remota.
    let json = json!({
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
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(11), true)
            .await
            .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 7);
    let schema = properties
        .schemas
        .get(&SchemaType::Type("Example".to_owned()))
        .expect("el schema Example debe existir");
    assert_eq!(schema.contract, EXAMPLE_CONTRACT);

    let state = get_subject(eval_node, governance_id.clone(), Some(11), true)
        .await
        .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 7);
    assert!(
        properties
            .schemas
            .contains_key(&SchemaType::Type("Example".to_owned()))
    );

    // SN 12: cambio solo de initial_value. Los compilers resuelven el
    // contrato actual contra su estado local (misma gov_version que la
    // request), sin que el contrato viaje por red.
    let json = json!({
        "schemas": {
            "change": [{
                "actual_id": "Example",
                "new_initial_value": {
                    "one": 10,
                    "two": 20,
                    "three": 30
                }
            }]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(12), true)
            .await
            .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 8);
    let schema = properties
        .schemas
        .get(&SchemaType::Type("Example".to_owned()))
        .expect("el schema Example debe existir");
    assert_eq!(schema.contract, EXAMPLE_CONTRACT);
    assert_eq!(
        schema.initial_value.0,
        json!({"one": 10, "two": 20, "three": 30})
    );

    // AveNode1 tiene que estar al día antes del siguiente compile remoto.
    get_subject(eval_node, governance_id.clone(), Some(12), true)
        .await
        .unwrap();

    // SN 13 (fallido): cambiar el initial_value de un schema que no
    // existe. Los compilers votan InvalidEvent y el evento commitea
    // fallido sin pasar por evaluación: el sn avanza pero la versión y
    // los schemas no cambian, también en el testigo.
    let json = json!({
        "schemas": {
            "change": [{
                "actual_id": "NotASchema",
                "new_initial_value": {
                    "one": 1,
                    "two": 2,
                    "three": 3
                }
            }]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(13), true)
            .await
            .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 8);
    assert_eq!(properties.schemas.len(), 1);
    assert_eq!(
        properties.roles_gov.compiler,
        BTreeSet::from(["AveNode1".to_owned(), "Owner".to_owned()])
    );

    let state = get_subject(eval_node, governance_id.clone(), Some(13), true)
        .await
        .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 8);
    assert_eq!(properties.schemas.len(), 1);

    // SN 14: cambio solo de contrato. El source viaja en el propio
    // evento (la rama que faltaba de resolve_compile_targets) y el
    // initial_value commiteado se mantiene intacto, como exige la
    // aplicación del evento. Cambiar al mismo valor sería un evento
    // inválido, así que se usa la otra versión del contrato de ejemplo
    // (misma forma de estado, distinto hash).
    let json = json!({
        "schemas": {
            "change": [{
                "actual_id": "Example",
                "new_contract": EXAMPLE_CONTRACT_V2
            }]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(14), true)
            .await
            .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 9);
    let schema = properties
        .schemas
        .get(&SchemaType::Type("Example".to_owned()))
        .expect("el schema Example debe existir");
    assert_eq!(schema.contract, EXAMPLE_CONTRACT_V2);
    assert_eq!(
        schema.initial_value.0,
        json!({"one": 10, "two": 20, "three": 30})
    );

    // AveNode1 tiene que estar al día antes del siguiente compile remoto.
    get_subject(eval_node, governance_id.clone(), Some(14), true)
        .await
        .unwrap();

    // SN 15: un solo evento añade dos schemas. La evidencia de compile
    // cubre varios contratos a la vez (mapa ordenado: si no fuese
    // determinista, los compilers firmarían resultados distintos y el
    // quórum no cerraría).
    let json = json!({
        "schemas": {
            "add": [
                {
                    "id": "Example2",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                        "three": 0
                    }
                },
                {
                    "id": "Example3",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                        "three": 0
                    }
                }
            ]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(15), true)
            .await
            .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 10);
    assert_eq!(properties.schemas.len(), 3);
    assert!(
        properties
            .schemas
            .contains_key(&SchemaType::Type("Example2".to_owned()))
    );
    assert!(
        properties
            .schemas
            .contains_key(&SchemaType::Type("Example3".to_owned()))
    );

    let state = get_subject(eval_node, governance_id.clone(), Some(15), true)
        .await
        .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 10);
    assert_eq!(properties.schemas.len(), 3);

    // SN 16: un mismo evento cambia un contrato y quita el rol compiler
    // a AveNode1. La fase compile se evalúa contra los roles ANTERIORES
    // al evento (quórum 2/2 con AveNode1 por red); tras el commit el set
    // de compilers queda reducido a {Owner}. El contrato vuelve a la
    // versión original (rollback).
    let json = json!({
        "schemas": {
            "change": [{
                "actual_id": "Example",
                "new_contract": EXAMPLE_CONTRACT
            }]
        },
        "roles": {
            "governance": {
                "remove": {
                    "compiler": ["AveNode1"]
                }
            }
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(16), true)
            .await
            .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 11);
    let schema = properties
        .schemas
        .get(&SchemaType::Type("Example".to_owned()))
        .expect("el schema Example debe existir");
    assert_eq!(schema.contract, EXAMPLE_CONTRACT);
    assert_eq!(
        properties.roles_gov.compiler,
        BTreeSet::from(["Owner".to_owned()])
    );

    // SN 17: con el set reducido a {Owner} la fase compile sigue
    // funcionando 1/1 (cambio solo de initial_value), también aplicado
    // en AveNode1 como testigo.
    let json = json!({
        "schemas": {
            "change": [{
                "actual_id": "Example",
                "new_initial_value": {
                    "one": 100,
                    "two": 200,
                    "three": 300
                }
            }]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(17), true)
            .await
            .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 12);
    let schema = properties
        .schemas
        .get(&SchemaType::Type("Example".to_owned()))
        .expect("el schema Example debe existir");
    assert_eq!(
        schema.initial_value.0,
        json!({"one": 100, "two": 200, "three": 300})
    );

    let state = get_subject(eval_node, governance_id.clone(), Some(17), true)
        .await
        .unwrap();
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 12);
}
#[test(tokio::test)]
// Una request atascada en la fase de aprobación (aprobador caído, sin
// quórum) se puede abortar manualmente con limpieza: el manager para
// los hijos de la fase con reintentos de red en vuelo, registra el
// abort y la gobernanza no avanza.
async fn test_gov_approval_request_aborted_manually() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            ..Default::default()
        })
        .await;

    let node1 = &nodes[0].api;

    let (mut node2, _node2_dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!(
            "/memory/{}",
            PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
        ),
        peers: vec![RoutingNode {
            peer_id: nodes[0].api.peer_id().to_string(),
            address: vec![nodes[0].listen_address.clone()],
        }],
        ..Default::default()
    })
    .await;
    node_running(&node2.api).await.unwrap();

    let governance_id =
        create_and_authorize_governance(node1, vec![&node2.api]).await;

    // SN 1: AveNode2 pasa a ser aprobador y todo cambio de gobernanza
    // exige la aprobación de todos los aprobadores (fixed 100).
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": node2.api.public_key()
                }
            ]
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
        "roles": {
            "governance": {
                "add": {
                    "approver": ["AveNode2"]
                }
            }
        }
    });

    let request_id = emit_fact(node1, governance_id.clone(), json, false)
        .await
        .unwrap();

    emit_approve(
        node1,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id,
        true,
    )
    .await
    .unwrap();

    get_subject(node1, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    // Con AveNode2 caído la aprobación no puede cerrar el quórum: la
    // fase se queda reintentando el envío de red.
    node2.token.cancel();
    join_all(node2.handler.iter_mut()).await;

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode3",
                    "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
                        .public_key()
                        .to_string()
                }
            ]
        }
    });

    // El helper espera al estado Approval: la fase está en vuelo.
    let request_id = emit_fact(node1, governance_id.clone(), json, false)
        .await
        .unwrap();

    // El owner aprueba; solo falta AveNode2, que está caído.
    emit_approve(
        node1,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        false,
    )
    .await
    .unwrap();

    // Abort manual con la fase de aprobación en vuelo.
    node1
        .manual_request_abort(governance_id.clone())
        .await
        .unwrap();

    wait_request_state(
        node1,
        request_id.clone(),
        Some(RequestState::Abort {
            subject_id: String::default(),
            who: String::default(),
            sn: None,
            error: String::default(),
        }),
    )
    .await
    .unwrap();

    let aborts = get_abort_request(node1, governance_id.clone(), request_id)
        .await
        .unwrap();
    assert_eq!(aborts.events.len(), 1);
    assert_eq!(
        aborts.events[0].error,
        "The user manually aborted the request"
    );

    // La gobernanza no ha avanzado: sigue en el SN 1.
    let state = get_subject(node1, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 1);
}
#[test(tokio::test)]
async fn test_delete_schema() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let node1 = &nodes[0].api;

    let governance_id = create_and_authorize_governance(node1, vec![]).await;

    let json = json!({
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
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ],
                            "creator": [
                                {
                                    "name": "Owner",
                                    "namespace": [],
                                    "quantity": 2
                                }
                            ],
                            "issuer": [
                                {
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ]
                        }

                }
            ]
        }
    });

    emit_fact(node1, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id, ..) =
        create_subject(node1, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(node1, subject_id.clone(), json, true)
        .await
        .unwrap();

    let state = get_subject(node1, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, node1.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, node1.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    let json = json!({
        "schemas": {
            "remove": ["Example"]
        }
    });

    emit_fact(node1, governance_id.clone(), json, true)
        .await
        .unwrap();

    create_subject(node1, governance_id.clone(), "Example", "", true)
        .await
        .unwrap_err();

    let json = json!({
        "ModOne": {
            "data": 200,
        }
    });

    emit_fact(node1, subject_id.clone(), json, true)
        .await
        .unwrap_err();
    let state = get_subject(node1, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, node1.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, node1.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );
}
#[test(tokio::test)]
async fn test_change_schema() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let node1 = &nodes[0].api;

    let governance_id = create_and_authorize_governance(node1, vec![]).await;

    let json = json!({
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
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ],
                            "creator": [
                                {
                                    "name": "Owner",
                                    "namespace": [],
                                    "quantity": 2
                                }
                            ],
                            "issuer": [
                                {
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ]
                        }

                }
            ]
        }
    });

    emit_fact(node1, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id, ..) =
        create_subject(node1, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(node1, subject_id.clone(), json, true)
        .await
        .unwrap();

    let state = get_subject(node1, subject_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, node1.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, node1.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    let json = json!({
        "schemas": {
            "change": [{
                "actual_id": "Example",
                "new_contract": CHANGED_SCHEMA_CONTRACT,
                "new_initial_value": {
                    "data": ""
                }
            }]
        }
    });

    emit_fact(node1, governance_id.clone(), json, true)
        .await
        .unwrap();

    let json = json!({
        "ChangeData": {
            "data": "AveLedger",
        }
    });

    emit_fact(node1, subject_id.clone(), json, true)
        .await
        .unwrap();
    let state = get_subject(node1, subject_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, node1.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, node1.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_eq!(
        state.properties,
        json!({
            "data": "AveLedger"
        })
    );
}
#[test(tokio::test)]
// Definimos 2 validadores con Quorum 1, pero solo funciona uno.
// Hay que tener en cuenta que seleccionar uno es rng, puede seleccionar
// uno que esté o que no
async fn test_gov_no_all_validators() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = &nodes[0].api;

    let governance_id =
        create_and_authorize_governance(owner_governance, vec![]).await;

    let offline_controller =
        KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();

    // add node bootstrap and ephemeral to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "offline",
                    "key": offline_controller
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "validator": [
                        "offline"
                    ]
                }
            }
        },
        "policies": {
            "governance": {
               "change": {
                    "evaluate": {
                        "fixed": 1
                    },
                    "validate": {
                        "fixed": 1
                    },
                    "compile": {
                        "fixed": 1
                    }
               }
            }
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let user = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    // add node bootstrap and ephemeral to governance
    let json = json!({
            "members": {
                "add": [
                    {
                        "name": "user",
                        "key": user
                    }
                ]
            },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let expected = GovernanceData {
        version: 2,
        members: BTreeMap::from([
            (
                "Owner".to_owned(),
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
            (
                "offline".to_owned(),
                PublicKey::from_str(&offline_controller).unwrap(),
            ),
            ("user".to_owned(), PublicKey::from_str(&user).unwrap()),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from(["Owner".to_owned()]),
            evaluator: BTreeSet::from(["Owner".to_owned()]),
            validator: BTreeSet::from([
                "Owner".to_owned(),
                "offline".to_owned(),
            ]),
            witness: BTreeSet::from(["Owner".to_owned()]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from(["Owner".to_owned()]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Majority,
            evaluate: Quorum::Fixed(1),
            validate: Quorum::Fixed(1),
            compile: Quorum::Fixed(1),
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(2), true)
            .await
            .unwrap();

    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected);
}
#[test(tokio::test)]
// Definimos 2 evaluadores con Quorum 1, pero solo funciona uno.
// Hay que tener en cuenta que seleccionar uno es rng, puede seleccionar
// uno que esté o que no.
async fn test_gov_no_all_evaluators() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = &nodes[0].api;

    let governance_id =
        create_and_authorize_governance(owner_governance, vec![]).await;

    let offline_controller =
        KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();

    // add node bootstrap and ephemeral to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "offline",
                    "key": offline_controller
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "evaluator": [
                        "offline"
                    ]
                }
            }
        },
        "policies": {
            "governance": {
               "change": {
                    "evaluate": {
                        "fixed": 1
                    },
                    "validate": {
                        "fixed": 1
                    }
               }
            }
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let user = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    // add node bootstrap and ephemeral to governance
    let json = json!({
            "members": {
                "add": [
                    {
                        "name": "user",
                        "key": user
                    }
                ]
            },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let expected = GovernanceData {
        version: 2,
        members: BTreeMap::from([
            (
                "Owner".to_owned(),
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
            (
                "offline".to_owned(),
                PublicKey::from_str(&offline_controller).unwrap(),
            ),
            ("user".to_owned(), PublicKey::from_str(&user).unwrap()),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from(["Owner".to_owned()]),
            evaluator: BTreeSet::from([
                "Owner".to_owned(),
                "offline".to_owned(),
            ]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from(["Owner".to_owned()]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from(["Owner".to_owned()]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Majority,
            evaluate: Quorum::Fixed(1),
            validate: Quorum::Fixed(1),
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(2), true)
            .await
            .unwrap();

    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_governance_properties_eq(state.properties, expected);
}
#[test(tokio::test)]
// Definimos 2 validadores con Quorum 1, pero solo funciona uno.
// Hay que tener en cuenta que seleccionar uno es rng, puede seleccionar
// uno que esté o que no
// Algunos eventos fallan, por lo que la versión de la governanza no aumenta
async fn test_gov_fail_no_all_evaluators() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = &nodes[0].api;

    let governance_id =
        create_and_authorize_governance(owner_governance, vec![]).await;

    let offline_controller =
        KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();

    // add node bootstrap and ephemeral to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "offline",
                    "key": offline_controller
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "evaluator": [
                        "offline"
                    ]
                }
            }
        },
        "policies": {
            "governance": {
               "change": {
                    "evaluate": {
                        "fixed": 1
                    },
                    "validate": {
                        "fixed": 1
                    }
               }
            }
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let mut keys = vec![];
    for i in 0..2 {
        let user = if i % 2 != 0 {
            let user = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
                .public_key()
                .to_string();

            keys.push(user.clone());

            user
        } else {
            String::default()
        };

        // add node bootstrap and ephemeral to governance
        let json = json!({
                "members": {
                    "add": [
                        {
                            "name": format!("user{}", i),
                            "key": user
                        }
                    ]
                },
        });

        emit_fact(owner_governance, governance_id.clone(), json, true)
            .await
            .unwrap();
    }

    let expected = GovernanceData {
        version: 2,
        members: BTreeMap::from([
            (
                "Owner".to_owned(),
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
            (
                "offline".to_owned(),
                PublicKey::from_str(&offline_controller).unwrap(),
            ),
            ("user1".to_owned(), PublicKey::from_str(&keys[0]).unwrap()),
        ]),
        roles_gov: RolesGov {
            approver: BTreeSet::from(["Owner".to_owned()]),
            evaluator: BTreeSet::from([
                "Owner".to_owned(),
                "offline".to_owned(),
            ]),
            validator: BTreeSet::from(["Owner".to_owned()]),
            witness: BTreeSet::from(["Owner".to_owned()]),
            issuer: RoleGovIssuer {
                signers: BTreeSet::from(["Owner".to_owned()]),
                any: false,
            },
            compiler: BTreeSet::from(["Owner".to_owned()]),
        },
        policies_gov: PolicyGov {
            approve: Quorum::Majority,
            evaluate: Quorum::Fixed(1),
            validate: Quorum::Fixed(1),
            compile: Quorum::Majority,
        },
        schemas: BTreeMap::new(),
        roles_schema: BTreeMap::new(),
        roles_tracker_schemas: RolesTrackerSchemas::default(),
        toolchain: GovernanceData::default().toolchain,
        policies_schema: BTreeMap::new(),
    };

    let state =
        get_subject(owner_governance, governance_id.clone(), Some(3), true)
            .await
            .unwrap();

    assert_eq!(state.subject_id, governance_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 0);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "governance");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 3);
    assert_governance_properties_eq(state.properties, expected);
}
#[test(tokio::test)]
async fn test_governance_schema_and_creator_viewpoints_state() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = &nodes[0].api;

    let governance_id = create_and_authorize_governance(owner, vec![]).await;

    let alice = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "Alice",
                    "key": alice
                }
            ]
        }
    });

    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    let json = json!({
        "schemas": {
            "add": [
                {
                    "id": "Example",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                        "three": 0
                    },
                    "viewpoints": ["agua", "basura", "NoViewpoints"]
                }
            ]
        },
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",
                    "add": {
                        "creator": [
                            {
                                "name": "Owner",
                                "namespace": [],
                                "quantity": 2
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

    let state = get_subject(owner, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    let governance = governance_properties(state.properties);
    let schema_id = SchemaType::Type("Example".to_owned());

    assert_eq!(governance.version, 2);
    assert_eq!(
        governance.schemas.get(&schema_id).unwrap().viewpoints,
        BTreeSet::from([
            "NoViewpoints".to_owned(),
            "agua".to_owned(),
            "basura".to_owned(),
        ])
    );

    let creator = governance
        .roles_schema
        .get(&schema_id)
        .unwrap()
        .creator
        .get(&RoleCreator::create("Owner", Namespace::new()))
        .unwrap();

    assert_eq!(
        creator.witnesses,
        BTreeSet::from([CreatorWitness {
            name: "Witnesses".to_owned(),
            viewpoints: BTreeSet::from(["AllViewpoints".to_owned()]),
        }])
    );

    let json = json!({
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",
                    "change": {
                        "creator": [
                            {
                                "actual_name": "Owner",
                                "actual_namespace": [],
                                "new_witnesses": [
                                    {
                                        "name": "Witnesses",
                                        "viewpoints": ["AllViewpoints"]
                                    },
                                    {
                                        "name": "Alice",
                                        "viewpoints": []
                                    }
                                ]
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

    let state = get_subject(owner, governance_id.clone(), Some(3), true)
        .await
        .unwrap();
    let governance = governance_properties(state.properties);
    let creator = governance
        .roles_schema
        .get(&schema_id)
        .unwrap()
        .creator
        .get(&RoleCreator::create("Owner", Namespace::new()))
        .unwrap();

    assert_eq!(
        creator.witnesses,
        BTreeSet::from([
            CreatorWitness {
                name: "Alice".to_owned(),
                viewpoints: BTreeSet::new(),
            },
            CreatorWitness {
                name: "Witnesses".to_owned(),
                viewpoints: BTreeSet::from(["AllViewpoints".to_owned()]),
            },
        ])
    );

    let json = json!({
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",
                    "change": {
                        "creator": [
                            {
                                "actual_name": "Owner",
                                "actual_namespace": [],
                                "new_witnesses": [
                                    {
                                        "name": "Witnesses",
                                        "viewpoints": ["AllViewpoints"]
                                    },
                                    {
                                        "name": "Alice",
                                        "viewpoints": ["NoViewpoints"]
                                    }
                                ]
                            }
                        ]
                    }
                }
            ]
        },
        "schemas": {
            "change": [
                {
                    "actual_id": "Example",
                    "new_viewpoints": ["agua", "basura", "vidrio", "NoViewpoints"]
                }
            ]
        }
    });

    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    let state = get_subject(owner, governance_id.clone(), Some(4), true)
        .await
        .unwrap();
    let governance = governance_properties(state.properties);
    let creator = governance
        .roles_schema
        .get(&schema_id)
        .unwrap()
        .creator
        .get(&RoleCreator::create("Owner", Namespace::new()))
        .unwrap();

    assert_eq!(governance.version, 4);
    assert_eq!(
        governance.schemas.get(&schema_id).unwrap().viewpoints,
        BTreeSet::from([
            "NoViewpoints".to_owned(),
            "agua".to_owned(),
            "basura".to_owned(),
            "vidrio".to_owned()
        ])
    );
    assert_eq!(
        creator.witnesses,
        BTreeSet::from([
            CreatorWitness {
                name: "Alice".to_owned(),
                viewpoints: BTreeSet::from(["NoViewpoints".to_owned()]),
            },
            CreatorWitness {
                name: "Witnesses".to_owned(),
                viewpoints: BTreeSet::from(["AllViewpoints".to_owned()]),
            },
        ])
    );
}
#[test(tokio::test)]
async fn test_governance_invalid_viewpoints_validation() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = &nodes[0].api;

    let governance_id = create_and_authorize_governance(owner, vec![]).await;

    let alice = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "Alice",
                    "key": alice
                }
            ]
        }
    });

    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    let json = json!({
        "schemas": {
            "add": [
                {
                    "id": "InvalidDuplicate",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                        "three": 0
                    },
                    "viewpoints": ["agua", "agua"]
                }
            ]
        }
    });

    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();
    let _ = get_subject(owner, governance_id.clone(), Some(2), true)
        .await
        .unwrap();

    let json = json!({
        "schemas": {
            "add": [
                {
                    "id": "InvalidReserved",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                        "three": 0
                    },
                    "viewpoints": ["AllViewpoints"]
                }
            ]
        }
    });

    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();
    let _ = get_subject(owner, governance_id.clone(), Some(3), true)
        .await
        .unwrap();

    let json = json!({
        "schemas": {
            "add": [
                {
                    "id": "Example",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                        "three": 0
                    },
                    "viewpoints": ["agua", "basura"]
                }
            ]
        },
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",
                    "add": {
                        "creator": [
                            {
                                "name": "Owner",
                                "namespace": [],
                                "quantity": 2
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
    let _ = get_subject(owner, governance_id.clone(), Some(4), true)
        .await
        .unwrap();

    let json = json!({
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",
                    "change": {
                        "creator": [
                            {
                                "actual_name": "Owner",
                                "actual_namespace": [],
                                "new_witnesses": [
                                    {
                                        "name": "Witnesses",
                                        "viewpoints": []
                                    }
                                ]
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
    let _ = get_subject(owner, governance_id.clone(), Some(5), true)
        .await
        .unwrap();

    let json = json!({
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",
                    "change": {
                        "creator": [
                            {
                                "actual_name": "Owner",
                                "actual_namespace": [],
                                "new_witnesses": [
                                    {
                                        "name": "Witnesses",
                                        "viewpoints": ["NoViewpoints"]
                                    }
                                ]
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
    let _ = get_subject(owner, governance_id.clone(), Some(6), true)
        .await
        .unwrap();

    let json = json!({
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",
                    "change": {
                        "creator": [
                            {
                                "actual_name": "Owner",
                                "actual_namespace": [],
                                "new_witnesses": [
                                    {
                                        "name": "Witnesses",
                                        "viewpoints": ["agua"]
                                    }
                                ]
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
    let _ = get_subject(owner, governance_id.clone(), Some(7), true)
        .await
        .unwrap();

    let json = json!({
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",
                    "change": {
                        "creator": [
                            {
                                "actual_name": "Owner",
                                "actual_namespace": [],
                                "new_witnesses": [
                                    {
                                        "name": "Alice",
                                        "viewpoints": ["vidrio"]
                                    }
                                ]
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
    let _ = get_subject(owner, governance_id.clone(), Some(8), true)
        .await
        .unwrap();

    let json = json!({
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",
                    "change": {
                        "creator": [
                            {
                                "actual_name": "Owner",
                                "actual_namespace": [],
                                "new_witnesses": [
                                    {
                                        "name": "Alice",
                                        "viewpoints": ["AllViewpoints", "agua"]
                                    }
                                ]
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
    let _ = get_subject(owner, governance_id.clone(), Some(9), true)
        .await
        .unwrap();

    let json = json!({
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",
                    "change": {
                        "creator": [
                            {
                                "actual_name": "Owner",
                                "actual_namespace": [],
                                "new_witnesses": [
                                    {
                                        "name": "Owner",
                                        "viewpoints": ["agua"]
                                    }
                                ]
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
    let _ = get_subject(owner, governance_id.clone(), Some(10), true)
        .await
        .unwrap();

    let state = get_subject(owner, governance_id.clone(), None, true)
        .await
        .unwrap();
    let governance = governance_properties(state.properties);
    let schema_id = SchemaType::Type("Example".to_owned());
    let creator = governance
        .roles_schema
        .get(&schema_id)
        .unwrap()
        .creator
        .get(&RoleCreator::create("Owner", Namespace::new()))
        .unwrap();

    assert_eq!(governance.version, 2);
    assert_eq!(
        creator.witnesses,
        BTreeSet::from([CreatorWitness {
            name: "Witnesses".to_owned(),
            viewpoints: BTreeSet::from(["AllViewpoints".to_owned()]),
        }])
    );
}
#[test(tokio::test)]
async fn test_sink_replay_and_external_db_battery() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner = nodes[0].api.clone();
    let bob = nodes[1].api.clone();
    let bob_pk = PublicKey::from_str(bob.public_key()).unwrap();
    let charlie_pk =
        KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key();
    let invalid_member_pk =
        KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&bob]).await;
    let governance_id_string = governance_id.to_string();

    let governance_setup_payload = json!({
        "members": {
            "add": [
                {
                    "name": "Bob",
                    "key": bob.public_key()
                },
                {
                    "name": "Charlie",
                    "key": charlie_pk.to_string()
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "witness": ["Bob"]
                }
            }
        }
    });

    emit_fact(
        &owner,
        governance_id.clone(),
        governance_setup_payload.clone(),
        true,
    )
    .await
    .unwrap();

    get_subject(&bob, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    emit_fact(
        &owner,
        governance_id.clone(),
        governance_setup_payload.clone(),
        true,
    )
    .await
    .unwrap();

    emit_transfer(
        &owner,
        governance_id.clone(),
        invalid_member_pk.clone(),
        true,
    )
    .await
    .unwrap();

    emit_transfer(&owner, governance_id.clone(), bob_pk.clone(), true)
        .await
        .unwrap();

    get_subject(&bob, governance_id.clone(), Some(4), true)
        .await
        .unwrap();

    emit_confirm(
        &bob,
        governance_id.clone(),
        Some("Charlie".to_owned()),
        true,
    )
    .await
    .unwrap();

    emit_reject(&bob, governance_id.clone(), true)
        .await
        .unwrap();

    owner
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(bob_pk.clone()),
        )
        .await
        .unwrap();
    owner.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&owner, governance_id.clone(), Some(6), true)
        .await
        .unwrap();

    emit_eol(&owner, governance_id.clone(), true).await.unwrap();

    let subject_state =
        get_subject(&owner, governance_id.clone(), Some(7), true)
            .await
            .unwrap();
    assert!(!subject_state.active);

    let api_events = get_events(&owner, governance_id.clone(), 8, true)
        .await
        .unwrap();
    let sink_events = wait_sink_events(&owner, governance_id.clone(), 8)
        .await
        .unwrap();

    assert_eq!(api_events.len(), 8);
    assert_eq!(sink_events.len(), 8);

    match &api_events[0].event {
        RequestEventDB::Create {
            name,
            description,
            schema_id,
            namespace,
        } => {
            assert_eq!(name.as_deref(), Some("Governance Tests"));
            assert_eq!(
                description.as_deref(),
                Some("A description for Governance Tests")
            );
            assert_eq!(schema_id, "governance");
            assert_eq!(namespace, "");
        }
        other => panic!("unexpected create event: {other:?}"),
    }

    match &api_events[1].event {
        RequestEventDB::GovernanceFact {
            payload,
            evaluation_response,
            approval_success,
            compilation_response,
        } => {
            assert_eq!(payload, &governance_setup_payload);
            match evaluation_response {
                EvalResDB::Patch(_) => {}
                other => {
                    panic!("unexpected governance fact result: {other:?}")
                }
            }
            assert_eq!(*approval_success, Some(true));
            assert!(
                compilation_response.is_none(),
                "members/roles fact runs no compilation: {compilation_response:?}"
            );
        }
        other => panic!("unexpected governance fact event: {other:?}"),
    }

    match &api_events[2].event {
        RequestEventDB::GovernanceFact {
            payload,
            evaluation_response,
            approval_success,
            compilation_response,
        } => {
            assert_eq!(payload, &governance_setup_payload);
            match evaluation_response {
                EvalResDB::Error(error) => {
                    assert!(!error.is_empty());
                }
                other => {
                    panic!(
                        "unexpected failed governance fact result: {other:?}"
                    )
                }
            }
            assert!(approval_success.is_none());
            assert!(
                compilation_response.is_none(),
                "members/roles fact runs no compilation: {compilation_response:?}"
            );
        }
        other => panic!("unexpected failed governance fact event: {other:?}"),
    }

    match &api_events[3].event {
        RequestEventDB::Transfer {
            evaluation_error,
            new_owner,
        } => {
            assert_eq!(new_owner, &invalid_member_pk.to_string());
            assert!(evaluation_error.is_some());
        }
        other => panic!("unexpected failed transfer event: {other:?}"),
    }

    match &api_events[4].event {
        RequestEventDB::Transfer {
            evaluation_error,
            new_owner,
        } => {
            assert_eq!(new_owner, &bob.public_key());
            assert!(evaluation_error.is_none());
        }
        other => panic!("unexpected successful transfer event: {other:?}"),
    }

    match &api_events[5].event {
        RequestEventDB::GovernanceConfirm {
            name_old_owner,
            evaluation_response,
        } => {
            assert_eq!(name_old_owner.as_deref(), Some("Charlie"));
            match evaluation_response {
                EvalResDB::Error(error) => {
                    assert!(!error.is_empty());
                }
                other => panic!("unexpected failed confirm result: {other:?}"),
            }
        }
        other => panic!("unexpected failed confirm event: {other:?}"),
    }

    assert!(matches!(api_events[6].event, RequestEventDB::Reject));
    assert!(matches!(api_events[7].event, RequestEventDB::EOL));

    for event in &sink_events {
        assert!(event.event_request_timestamp > 0);
        assert!(event.event_ledger_timestamp > 0);
        assert!(event.sink_timestamp > 0);
    }

    match &sink_events[0].payload {
        DataToSinkEvent::Create {
            governance_id: event_governance_id,
            subject_id,
            owner: event_owner,
            schema_id,
            namespace,
            sn,
            gov_version,
            state,
        } => {
            assert!(event_governance_id.is_none());
            assert_eq!(subject_id, &governance_id_string);
            assert_eq!(event_owner, &owner.public_key());
            assert_eq!(schema_id, &SchemaType::Governance);
            assert_eq!(namespace, "");
            assert_eq!(*sn, 0);
            assert_eq!(*gov_version, 0);
            assert!(state.is_object());
        }
        other => panic!("unexpected sink create event: {other:?}"),
    }
    assert_eq!(sink_events[0].public_key, owner.public_key());

    match &sink_events[1].payload {
        DataToSinkEvent::FactFull {
            governance_id: event_governance_id,
            subject_id,
            schema_id,
            viewpoints,
            issuer,
            owner: event_owner,
            payload,
            patch,
            success,
            error,
            sn,
            gov_version,
        } => {
            assert!(event_governance_id.is_none());
            assert_eq!(subject_id, &governance_id_string);
            assert_eq!(schema_id, &SchemaType::Governance);
            assert!(viewpoints.is_empty());
            assert_eq!(issuer, &owner.public_key());
            assert_eq!(event_owner, &owner.public_key());
            assert_eq!(payload, &governance_setup_payload);
            assert!(patch.is_some());
            assert!(*success);
            assert!(error.is_none());
            assert_eq!(*sn, 1);
            assert_eq!(*gov_version, 0);
        }
        other => panic!("unexpected sink successful fact event: {other:?}"),
    }
    assert_eq!(sink_events[1].public_key, owner.public_key());

    match &sink_events[2].payload {
        DataToSinkEvent::FactFull {
            governance_id: event_governance_id,
            subject_id,
            schema_id,
            viewpoints,
            issuer,
            owner: event_owner,
            payload,
            patch,
            success,
            error,
            sn,
            gov_version,
        } => {
            assert!(event_governance_id.is_none());
            assert_eq!(subject_id, &governance_id_string);
            assert_eq!(schema_id, &SchemaType::Governance);
            assert!(viewpoints.is_empty());
            assert_eq!(issuer, &owner.public_key());
            assert_eq!(event_owner, &owner.public_key());
            assert_eq!(payload, &governance_setup_payload);
            assert!(patch.is_none());
            assert!(!success);
            assert!(error.is_some());
            assert_eq!(*sn, 2);
            assert_eq!(*gov_version, 1);
        }
        other => panic!("unexpected sink failed fact event: {other:?}"),
    }
    assert_eq!(sink_events[2].public_key, owner.public_key());

    match &sink_events[3].payload {
        DataToSinkEvent::Transfer {
            governance_id: event_governance_id,
            subject_id,
            schema_id,
            owner: event_owner,
            new_owner,
            success,
            error,
            sn,
            gov_version,
        } => {
            assert!(event_governance_id.is_none());
            assert_eq!(subject_id, &governance_id_string);
            assert_eq!(schema_id, &SchemaType::Governance);
            assert_eq!(event_owner, &owner.public_key());
            assert_eq!(new_owner, &invalid_member_pk.to_string());
            assert!(!success);
            assert!(error.is_some());
            assert_eq!(*sn, 3);
            assert_eq!(*gov_version, 1);
        }
        other => panic!("unexpected sink failed transfer event: {other:?}"),
    }
    assert_eq!(sink_events[3].public_key, owner.public_key());

    match &sink_events[4].payload {
        DataToSinkEvent::Transfer {
            governance_id: event_governance_id,
            subject_id,
            schema_id,
            owner: event_owner,
            new_owner,
            success,
            error,
            sn,
            gov_version,
        } => {
            assert!(event_governance_id.is_none());
            assert_eq!(subject_id, &governance_id_string);
            assert_eq!(schema_id, &SchemaType::Governance);
            assert_eq!(event_owner, &owner.public_key());
            assert_eq!(new_owner, &bob.public_key());
            assert!(*success);
            assert!(error.is_none());
            assert_eq!(*sn, 4);
            assert_eq!(*gov_version, 1);
        }
        other => panic!("unexpected sink successful transfer event: {other:?}"),
    }
    assert_eq!(sink_events[4].public_key, owner.public_key());

    match &sink_events[5].payload {
        DataToSinkEvent::Confirm {
            governance_id: event_governance_id,
            subject_id,
            schema_id,
            sn,
            patch,
            success,
            error,
            gov_version,
            name_old_owner,
        } => {
            assert!(event_governance_id.is_none());
            assert_eq!(subject_id, &governance_id_string);
            assert_eq!(schema_id, &SchemaType::Governance);
            assert_eq!(*sn, 5);
            assert!(patch.is_none());
            assert!(!success);
            assert!(error.is_some());
            assert_eq!(*gov_version, 2);
            assert_eq!(name_old_owner.as_deref(), Some("Charlie"));
        }
        other => panic!("unexpected sink failed confirm event: {other:?}"),
    }
    assert_eq!(sink_events[5].public_key, owner.public_key());

    match &sink_events[6].payload {
        DataToSinkEvent::Reject {
            governance_id: event_governance_id,
            subject_id,
            schema_id,
            sn,
            gov_version,
        } => {
            assert!(event_governance_id.is_none());
            assert_eq!(subject_id, &governance_id_string);
            assert_eq!(schema_id, &SchemaType::Governance);
            assert_eq!(*sn, 6);
            assert_eq!(*gov_version, 2);
        }
        other => panic!("unexpected sink reject event: {other:?}"),
    }
    assert_eq!(sink_events[6].public_key, owner.public_key());

    match &sink_events[7].payload {
        DataToSinkEvent::Eol {
            governance_id: event_governance_id,
            subject_id,
            schema_id,
            sn,
            gov_version,
        } => {
            assert!(event_governance_id.is_none());
            assert_eq!(subject_id, &governance_id_string);
            assert_eq!(schema_id, &SchemaType::Governance);
            assert_eq!(*sn, 7);
            assert_eq!(*gov_version, 3);
        }
        other => panic!("unexpected sink eol event: {other:?}"),
    }
    assert_eq!(sink_events[7].public_key, owner.public_key());
}
#[test(tokio::test)]
// test_build_batch_gov: Emisor construye batch de governance
//
// Qué se prueba:
//   `build_distribution_batch` para una governance. Verifica que el emisor
//   construye correctamente un batch de eventos de gobernanza (is_gov=true),
//   sin transfer_event, con los límites de gov_version aplicados.
//
// Setup:
//   1. Owner crea gobernanza con batch_size=2 (ledger_batch_size pequeño).
//   2. Owner emite 1 fact de config + 3 facts (SN llega a 4:
//      create SN=0 + config SN=1 + 3 facts SN=2..4).
//   3. Witness W1 se autoriza con owner y hace update_subject.
//   4. Verificar que W1 recibe TODOS los eventos (el batch se divide en
//      múltiples chunks porque batch_size=2 < total_events).
//   5. Verificar que W1 tiene el mismo SN que owner.
//
async fn test_build_batch_gov() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ledger_batch_size: Some(2),
            ..Default::default()
        })
        .await;
    let owner = &nodes[0].api;
    let witness = &nodes[1].api;

    let governance_id =
        create_and_authorize_governance(owner, vec![witness]).await;

    // Configurar gobernanza: añadir witness como witness y member
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": witness.public_key()
                }
            ]
        }
    });
    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    // Emitir más facts para crear múltiples SN
    for i in 1..=3 {
        let json = json!({
            "members": {
                "add": [
                    {
                        "name": format!("Fake{}", i),
                        "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
                            .public_key()
                            .to_string()
                    }
                ]
            }
        });
        emit_fact(owner, governance_id.clone(), json, true)
            .await
            .unwrap();
    }

    // Witness se autoriza con owner como fuente
    witness
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(PublicKey::from_str(owner.public_key()).unwrap()),
        )
        .await
        .unwrap();

    // Witness pide update → debe recibir todos los chunks
    witness.update_subject(governance_id.clone()).await.unwrap();

    // Verificar que witness tiene el mismo SN que owner (SN=5)
    get_subject(owner, governance_id.clone(), Some(4), true)
        .await
        .unwrap();

    get_subject(witness, governance_id.clone(), Some(4), true)
        .await
        .unwrap();
}
#[test(tokio::test)]
// test_update_offer_gov: Receptor responde a GetLastSn con governance
//
// Qué se prueba:
//   `build_last_sn_offer` para una governance. Cuando un receptor solicita
//   el último SN de una governance, el emisor debe responder correctamente
//   con el SN, is_all, y los metadatos de gobernanza.
//
// Setup:
//   1. Owner crea gobernanza (SN=0).
//   2. Owner emite fact → SN=1.
//   3. Witness W1 se autoriza y hace update_subject → obtiene SN=1.
//   4. Owner emite más facts → SN avanza a 3.
//   5. W1 hace update_subject de nuevo → debe obtener SN=3.
//   6. Verificar que W1 siempre recibe el SN más alto ofrecido por owner.
//
async fn test_update_offer_gov() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = &nodes[0].api;
    let witness = &nodes[1].api;

    let governance_id =
        create_and_authorize_governance(owner, vec![witness]).await;

    // Configurar gobernanza: añadir witness como witness y member
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": witness.public_key()
                }
            ]
        }
    });
    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    // Witness se autoriza y obtiene SN=1
    witness
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(PublicKey::from_str(owner.public_key()).unwrap()),
        )
        .await
        .unwrap();
    witness.update_subject(governance_id.clone()).await.unwrap();

    get_subject(witness, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    // Owner emite más facts → SN=2 y SN=3
    for i in 1..=2 {
        let json = json!({
            "members": {
                "add": [
                    {
                        "name": format!("Fake{}", i),
                        "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
                            .public_key()
                            .to_string()
                    }
                ]
            }
        });
        emit_fact(owner, governance_id.clone(), json, true)
            .await
            .unwrap();
    }

    // Witness pide update de nuevo → debe llegar a SN=3
    witness.update_subject(governance_id.clone()).await.unwrap();

    get_subject(witness, governance_id.clone(), Some(3), true)
        .await
        .unwrap();
}
#[test(tokio::test)]
// Wiping derived state is strictly worse than any crash window: if
// the boot replay heals a purged register back to the ledger tip, it
// heals any crash loss too.
async fn test_reconcile_heals_role_wipe() {
    let (mut nodes, mut dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let node1 = nodes[0].api.clone();
    let node2 = nodes[1].api.clone();

    let governance_id =
        create_and_authorize_governance(&node1, vec![&node2]).await;

    let owner_key = PublicKey::from_str(node1.public_key()).unwrap();
    let node2_key = PublicKey::from_str(node2.public_key()).unwrap();

    // v1: add N2 as evaluator (both nodes live, so quorum votes arrive).
    // Fixed evaluation quorum: N2 must never be on the critical path
    // of later votes.
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "N2",
                    "key": node2.public_key()
                }
            ]
        },
        "policies": {
            "governance": {
                "change": {
                    "evaluate": {
                        "fixed": 1
                    }
                }
            }
        },
        "roles": {
            "governance": {
                "add": {
                    "evaluator": ["N2"],
                }
            }
        }
    });
    let request_id_v1 = emit_fact(&node1, governance_id.clone(), json, false)
        .await
        .unwrap();
    emit_approve(
        &node1,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id_v1,
        true,
    )
    .await
    .unwrap();

    // v2: remove N2 (cascade drops its evaluator grant).
    let json = json!({
        "members": {
            "remove": ["N2"]
        }
    });
    let request_id_v2 = emit_fact(&node1, governance_id.clone(), json, false)
        .await
        .unwrap();
    emit_approve(
        &node1,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id_v2,
        true,
    )
    .await
    .unwrap();

    // v3: re-add N2 as evaluator.
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "N2",
                    "key": node2.public_key()
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "evaluator": ["N2"],
                }
            }
        }
    });
    let request_id_v3 = emit_fact(&node1, governance_id.clone(), json, false)
        .await
        .unwrap();
    emit_approve(
        &node1,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id_v3,
        true,
    )
    .await
    .unwrap();

    let state = get_subject(&node1, governance_id.clone(), Some(3), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 3);
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 3);
    assert!(properties.members.contains_key("N2"));

    let evaluators = node1
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert!(evaluators.contains(&owner_key));
    assert!(evaluators.contains(&node2_key));

    // Wipe derived state and reboot: the replay must converge back.
    node1
        .test_purge_register(governance_id.clone(), "role")
        .await
        .unwrap();

    nodes[0].token.cancel();
    join_all(nodes[0].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (new_node, mut new_dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        peers: vec![],
        always_accept: true,
        keys: Some(nodes[0].keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    dirs.append(&mut new_dirs);

    let api = new_node.api.clone();
    node_running(&api).await.unwrap();

    let state = get_subject(&api, governance_id.clone(), Some(3), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 3);
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 3);
    assert!(properties.members.contains_key("N2"));

    let evaluators = api
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert!(evaluators.contains(&owner_key));
    assert!(evaluators.contains(&node2_key));

    node_running(&api).await.unwrap();
}
#[test(tokio::test)]
// Ownership rotation must survive derived-state loss: after wiping
// the registers and rebooting, the new owner is in charge and the
// old owner key holds no roles.
async fn test_reconcile_heals_rotation() {
    let (mut nodes, mut dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let future_owner = nodes[0].api.clone();
    let owner_governance = nodes[1].api.clone();

    let governance_id =
        create_and_authorize_governance(&owner_governance, vec![&future_owner])
            .await;

    let old_key = PublicKey::from_str(owner_governance.public_key()).unwrap();
    let new_key = PublicKey::from_str(future_owner.public_key()).unwrap();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": future_owner.public_key()
                }
            ]
        },
            "roles": {
                "governance": {
                    "add": {
                        "witness": ["AveNode1"],
                        "compiler": ["AveNode1"],
                    }
                }
            }
    });
    emit_fact(&owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    emit_transfer(
        &owner_governance,
        governance_id.clone(),
        new_key.clone(),
        true,
    )
    .await
    .unwrap();

    emit_confirm(&future_owner, governance_id.clone(), None, true)
        .await
        .unwrap();

    let state = get_subject(&future_owner, governance_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.owner, future_owner.public_key());

    let evaluators = future_owner
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert!(evaluators.contains(&new_key));
    assert!(!evaluators.contains(&old_key));

    // Wipe rotation state and reboot the new owner.
    future_owner
        .test_purge_register(governance_id.clone(), "role")
        .await
        .unwrap();
    future_owner
        .test_purge_register(governance_id.clone(), "subject")
        .await
        .unwrap();
    future_owner
        .test_purge_register(governance_id.clone(), "witnesses")
        .await
        .unwrap();

    nodes[0].token.cancel();
    join_all(nodes[0].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (new_node, mut new_dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        peers: vec![],
        always_accept: true,
        keys: Some(nodes[0].keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    dirs.append(&mut new_dirs);

    let api = new_node.api.clone();
    node_running(&api).await.unwrap();

    let state = get_subject(&api, governance_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.owner, future_owner.public_key());

    let evaluators = api
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert!(evaluators.contains(&new_key));
    assert!(!evaluators.contains(&old_key));

    node_running(&api).await.unwrap();
}
#[test(tokio::test)]
// A graceful shutdown marks the boot clean, so the reboot skips the
// replay and still converges: same ledger, same properties, same
// register state.
async fn test_clean_boot_skips_replay() {
    let (mut nodes, mut dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            ..Default::default()
        })
        .await;
    let node1 = nodes[0].api.clone();

    let governance_id = create_and_authorize_governance(&node1, vec![]).await;

    let owner_key = PublicKey::from_str(node1.public_key()).unwrap();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "M1",
                    "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
                        .public_key()
                        .to_string()
                }
            ]
        }
    });
    let request_id_f1 = emit_fact(&node1, governance_id.clone(), json, false)
        .await
        .unwrap();
    emit_approve(
        &node1,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id_f1,
        true,
    )
    .await
    .unwrap();

    let state = get_subject(&node1, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 1);
    let evaluators = node1
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert!(evaluators.contains(&owner_key));

    // Graceful-shutdown handshake, then reboot on the same stores.
    node1.prepare_clean_shutdown().await;
    nodes[0].token.cancel();
    join_all(nodes[0].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (new_node, mut new_dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        peers: vec![],
        always_accept: true,
        keys: Some(nodes[0].keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    dirs.append(&mut new_dirs);

    let api = new_node.api.clone();
    node_running(&api).await.unwrap();

    let state = get_subject(&api, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 1);
    assert_eq!(governance_properties(state.properties).version, 1);

    let evaluators = api
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert!(evaluators.contains(&owner_key));

    // The rebooted node accepts traffic: readiness flipped, so the
    // skip path reported instead of wedging the gate.
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "M2",
                    "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
                        .public_key()
                        .to_string()
                }
            ]
        }
    });
    let request_id_f2 = emit_fact(&api, governance_id.clone(), json, false)
        .await
        .unwrap();
    emit_approve(
        &api,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id_f2,
        true,
    )
    .await
    .unwrap();

    let state = get_subject(&api, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 2);
    assert_eq!(governance_properties(state.properties).version, 2);

    node_running(&api).await.unwrap();
}
#[test(tokio::test)]
// An in-flight request at shutdown completes after reboot, either
// way: applied before death (replay heals registers, resume finds
// nothing) or re-driven by resume (dirty replay plus deferred Run).
// Both branches converge on the same assertions.
async fn test_inflight_resume_after_reboot() {
    let (mut nodes, mut dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            ..Default::default()
        })
        .await;
    let node1 = nodes[0].api.clone();

    let governance_id = create_and_authorize_governance(&node1, vec![]).await;

    let fake_key =
        KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key();
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "M1",
                    "key": fake_key.to_string()
                }
            ]
        }
    });
    let request_id = emit_fact(&node1, governance_id.clone(), json, false)
        .await
        .unwrap();

    // Wait until the handler registered the request: killing before
    // registration would leave nothing to resume or replay anywhere.
    for _ in 0..100 {
        if node1.get_request_state(request_id.clone()).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Vote without waiting, then wait until the vote lands (the
    // request leaves Approval): either the event applies before
    // death or resume plus replay complete it after reboot. Both
    // branches converge on the same assertions.
    emit_approve(
        &node1,
        governance_id.clone(),
        ApprovalStateRes::Accepted,
        request_id.clone(),
        false,
    )
    .await
    .unwrap();
    for _ in 0..100 {
        let voted = node1
            .get_request_state(request_id.clone())
            .await
            .is_ok_and(|state| {
                !matches!(
                    state.state,
                    RequestState::InQueue
                        | RequestState::Handling
                        | RequestState::Approval
                )
            });
        if voted {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    nodes[0].token.cancel();
    join_all(nodes[0].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (new_node, mut new_dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        peers: vec![],
        always_accept: true,
        keys: Some(nodes[0].keys.clone()),
        local_db: Some(dirs[0].path().to_path_buf()),
        ext_db: Some(dirs[1].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    dirs.append(&mut new_dirs);

    let api = new_node.api.clone();
    node_running(&api).await.unwrap();

    // Barrier: a live register read queues behind governance
    // pre_start, so the assertions below observe post-boot state
    // instead of pre-reboot ext_db rows.
    let owner_key = PublicKey::from_str(node1.public_key()).unwrap();
    let evaluators = api
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert!(evaluators.contains(&owner_key));

    let state = get_subject(&api, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 1);
    let properties = governance_properties(state.properties);
    assert_eq!(properties.version, 1);
    assert!(properties.members.contains_key("M1"));

    node_running(&api).await.unwrap();
}

#[test(tokio::test)]
// Change de contrato (Example A -> V2) como tercer fact de una
// gobernanza nueva con tracker y testigos: compila de verdad y
// commitea sn3. Presupuesto de 60s: si algo se atasca, el test
// falla en vez de colgar la suite.
async fn test_gov_change_contract_with_tracker_and_witnesses() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let (node1, mut dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            always_accept: true,
            ..Default::default()
        })
        .await;
        node_running(&node1.api).await.unwrap();
        let peer1 = RoutingNode {
            peer_id: node1.api.peer_id().to_string(),
            address: vec![node1.listen_address.clone()],
        };
        let (node2, mut new_dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            peers: vec![peer1.clone()],
            always_accept: true,
            ..Default::default()
        })
        .await;
        dirs.append(&mut new_dirs);
        node_running(&node2.api).await.unwrap();
        let (node3, mut new_dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            peers: vec![peer1],
            always_accept: true,
            ..Default::default()
        })
        .await;
        dirs.append(&mut new_dirs);
        node_running(&node3.api).await.unwrap();

        let owner = &node1.api;
        let witness = &node2.api;

        let governance_id =
            create_and_authorize_governance(owner, vec![witness]).await;

        // sn1: miembro + schema Example (A) + testigo de gobernanza.
        let json = json!({
            "members": {"add": [{"name": "AveNode2", "key": witness.public_key()}]},
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
                "viewpoints": ["agua", "basura"],
            }]},
            "roles": {
                "governance": {"add": {"witness": ["AveNode2"]}},
            },
        });
        emit_fact(owner, governance_id.clone(), json, true).await.unwrap();
        let _ = get_subject(owner, governance_id.clone(), Some(1), true)
            .await
            .unwrap();

        // sn2: roles del schema (owner evalua y valida, testigo observa).
        let json = json!({
            "roles": {"schema": [{
                "schema_id": "Example",
                "add": {
                    "evaluator": [{"name": "Owner", "namespace": []}],
                    "validator": [{"name": "Owner", "namespace": []}],
                    "creator": [
                        {"name": "Owner", "namespace": [], "quantity": "infinity"},
                        {"name": "AveNode2", "namespace": [], "quantity": "infinity"},
                    ],
                    "issuer": [{"name": "Owner", "namespace": []}],
                    "witness": [{"name": "AveNode2", "namespace": []}],
                },
            }]},
        });
        emit_fact(owner, governance_id.clone(), json, true).await.unwrap();
        let _ = get_subject(owner, governance_id.clone(), Some(2), true)
            .await
            .unwrap();

        // Tracker del owner con un fact: hay ledger vivo bajo la gov.
        let (tracker_id, ..) =
            create_subject(owner, governance_id.clone(), "Example", "", true)
                .await
                .unwrap();
        emit_fact(owner, tracker_id.clone(), json!({"ModOne": {"data": 10}}), true)
            .await
            .unwrap();
        let _ = get_subject(owner, tracker_id.clone(), Some(1), true)
            .await
            .unwrap();

        // sn3: change Example A -> V2, commitea sn3.
        let json = json!({
            "schemas": {"change": [{
                "actual_id": "Example",
                "new_contract": EXAMPLE_CONTRACT_V2,
            }]},
        });
        emit_fact(owner, governance_id.clone(), json, true).await.unwrap();
        let state = get_subject(owner, governance_id.clone(), Some(3), true)
            .await
            .unwrap();
        assert_eq!(state.sn, 3);
        let gov = governance_properties(state.properties);
        assert_eq!(gov.version, 3);

        // El contrato que corre es V2: acepta three = 50.
        emit_fact(owner, tracker_id.clone(), json!({"ModThree": {"data": 50}}), true)
            .await
            .unwrap();
        let state = get_subject(owner, tracker_id.clone(), Some(2), true)
            .await
            .unwrap();
        assert_eq!(state.properties, json!({"one": 10, "two": 0, "three": 50}));

        // El testigo tambien ve sn3: la distribucion no depende
        // de su voto.
        let state = get_subject(witness, governance_id.clone(), Some(3), true)
            .await
            .unwrap();
        assert_eq!(state.sn, 3);

        node_running(owner).await.unwrap();
        node_running(witness).await.unwrap();
        node_running(&node3.api).await.unwrap();
    })
    .await
    .expect("test overran its 60s budget");
}

#[test(tokio::test)]
// Change con dos approvers (Owner + AveNode2, votan los dos):
// el change compila V2 y commitea sn3. Presupuesto de 60s: si
// algo se atasca, el test falla en vez de colgar la suite.
async fn test_gov_change_with_two_approvers() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let (node1, mut dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            always_accept: true,
            ..Default::default()
        })
        .await;
        node_running(&node1.api).await.unwrap();
        let peer1 = RoutingNode {
            peer_id: node1.api.peer_id().to_string(),
            address: vec![node1.listen_address.clone()],
        };
        let (node2, mut new_dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            peers: vec![peer1.clone()],
            always_accept: true,
            ..Default::default()
        })
        .await;
        dirs.append(&mut new_dirs);
        node_running(&node2.api).await.unwrap();
        let (node3, mut new_dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            peers: vec![peer1],
            always_accept: true,
            ..Default::default()
        })
        .await;
        dirs.append(&mut new_dirs);
        node_running(&node3.api).await.unwrap();

        let owner = &node1.api;
        let witness = &node2.api;

        let governance_id =
            create_and_authorize_governance(owner, vec![witness]).await;

        // sn1: miembro + schema Example (A) + testigo de gobernanza.
        let json = json!({
            "members": {"add": [{"name": "AveNode2", "key": witness.public_key()}]},
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
                "viewpoints": ["agua", "basura"],
            }]},
            "roles": {
                "governance": {"add": {"witness": ["AveNode2"]}},
            },
        });
        emit_fact(owner, governance_id.clone(), json, true).await.unwrap();
        let _ = get_subject(owner, governance_id.clone(), Some(1), true)
            .await
            .unwrap();

        // sn2: roles del schema + AveNode2 como approver de gobernanza.
        let json = json!({
            "roles": {
                "governance": {"add": {"approver": ["AveNode2"]}},
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [{"name": "Owner", "namespace": []}],
                        "validator": [{"name": "Owner", "namespace": []}],
                        "creator": [
                            {"name": "Owner", "namespace": [], "quantity": "infinity"},
                            {"name": "AveNode2", "namespace": [], "quantity": "infinity"},
                        ],
                        "issuer": [{"name": "Owner", "namespace": []}],
                        "witness": [{"name": "AveNode2", "namespace": []}],
                    },
                }],
            },
        });
        emit_fact(owner, governance_id.clone(), json, true).await.unwrap();
        let _ = get_subject(owner, governance_id.clone(), Some(2), true)
            .await
            .unwrap();

        // Tracker del owner con un fact.
        let (tracker_id, ..) =
            create_subject(owner, governance_id.clone(), "Example", "", true)
                .await
                .unwrap();
        emit_fact(owner, tracker_id.clone(), json!({"ModOne": {"data": 10}}), true)
            .await
            .unwrap();
        let _ = get_subject(owner, tracker_id.clone(), Some(1), true)
            .await
            .unwrap();

        // sn3: change Example A -> V2. Votan los dos approvers
        // (aceptacion automatica) y commitea sn3.
        let json = json!({
            "schemas": {"change": [{
                "actual_id": "Example",
                "new_contract": EXAMPLE_CONTRACT_V2,
            }]},
        });
        emit_fact(owner, governance_id.clone(), json, true).await.unwrap();
        let state = get_subject(owner, governance_id.clone(), Some(3), true)
            .await
            .unwrap();
        assert_eq!(state.sn, 3);

        node_running(owner).await.unwrap();
        node_running(witness).await.unwrap();
        node_running(&node3.api).await.unwrap();
    })
    .await
    .expect("test overran its 60s budget");
}

#[test(tokio::test)]
// Change con restart del owner en mitad del vuelo: el change
// debe recuperarse y commitear sn3. Presupuesto de 60s: si la
// recuperacion se atasca, el test falla en vez de colgar.
async fn test_gov_change_with_owner_restart_midflight() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let contracts_dir = tempfile::tempdir().unwrap();
        let (mut node1, mut dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            always_accept: true,
            contracts_path: Some(contracts_dir.path().to_path_buf()),
            ..Default::default()
        })
        .await;
        node_running(&node1.api).await.unwrap();
        let peer1 = RoutingNode {
            peer_id: node1.api.peer_id().to_string(),
            address: vec![node1.listen_address.clone()],
        };
        let (node2, mut new_dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            peers: vec![peer1],
            always_accept: true,
            ..Default::default()
        })
        .await;
        dirs.append(&mut new_dirs);
        node_running(&node2.api).await.unwrap();
        let peer2 = RoutingNode {
            peer_id: node2.api.peer_id().to_string(),
            address: vec![node2.listen_address.clone()],
        };

        let owner_key = node1.keys.clone();
        let owner_api = node1.api.clone();
        let witness_api = node2.api.clone();

        let governance_id =
            create_and_authorize_governance(&owner_api, vec![&witness_api])
                .await;

        // sn1: miembro + schema Example (A) + testigo de gobernanza.
        let json = json!({
            "members": {"add": [{"name": "AveNode2", "key": witness_api.public_key()}]},
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
            }]},
            "roles": {
                "governance": {"add": {"witness": ["AveNode2"]}},
            },
        });
        emit_fact(&owner_api, governance_id.clone(), json, true)
            .await
            .unwrap();
        let _ = get_subject(&owner_api, governance_id.clone(), Some(1), true)
            .await
            .unwrap();

        // sn2: roles del schema.
        let json = json!({
            "roles": {"schema": [{
                "schema_id": "Example",
                "add": {
                    "evaluator": [{"name": "Owner", "namespace": []}],
                    "validator": [{"name": "Owner", "namespace": []}],
                    "creator": [
                        {"name": "Owner", "namespace": [], "quantity": "infinity"},
                        {"name": "AveNode2", "namespace": [], "quantity": "infinity"},
                    ],
                    "issuer": [{"name": "Owner", "namespace": []}],
                    "witness": [{"name": "AveNode2", "namespace": []}],
                },
            }]},
        });
        emit_fact(&owner_api, governance_id.clone(), json, true)
            .await
            .unwrap();
        let _ = get_subject(&owner_api, governance_id.clone(), Some(2), true)
            .await
            .unwrap();

        // sn3: change Example A -> V2 sin espera y restart
        // inmediato del owner: la request sigue en vuelo seguro.
        let json = json!({
            "schemas": {"change": [{
                "actual_id": "Example",
                "new_contract": EXAMPLE_CONTRACT_V2,
            }]},
        });
        emit_fact(&owner_api, governance_id.clone(), json, false)
            .await
            .unwrap();

        node1.token.cancel();
        join_all(node1.handler.iter_mut()).await;

        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let (new_node, mut new_dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!("/memory/{port}"),
            peers: vec![peer2],
            always_accept: true,
            keys: Some(owner_key),
            local_db: Some(dirs[0].path().to_path_buf()),
            ext_db: Some(dirs[1].path().to_path_buf()),
            contracts_path: Some(contracts_dir.path().to_path_buf()),
            ..Default::default()
        })
        .await;
        dirs.append(&mut new_dirs);

        let api = new_node.api.clone();
        node_running(&api).await.unwrap();

        // La request se recupera y el change commitea sn3.
        let state = get_subject(&api, governance_id.clone(), Some(3), true)
            .await
            .unwrap();
        assert_eq!(state.sn, 3);
        let gov = governance_properties(state.properties);
        assert_eq!(gov.version, 3);

        node_running(&api).await.unwrap();
        node_running(&witness_api).await.unwrap();
    })
    .await
    .expect("test overran its 60s budget");
}

#[test(tokio::test)]
// Change a contrato invalido (base64 truncado): aborta sin
// dejar evento y el siguiente schema-add commitea. Presupuesto
// de 60s: si el add posterior se atasca tras el abort, el test
// falla en vez de colgar.
async fn test_gov_invalid_change_aborts_and_next_add_commits() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let (node1, mut dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            always_accept: true,
            ..Default::default()
        })
        .await;
        node_running(&node1.api).await.unwrap();
        let peer1 = RoutingNode {
            peer_id: node1.api.peer_id().to_string(),
            address: vec![node1.listen_address.clone()],
        };
        let (node2, mut new_dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            peers: vec![peer1],
            always_accept: false,
            ..Default::default()
        })
        .await;
        dirs.append(&mut new_dirs);
        node_running(&node2.api).await.unwrap();

        let owner = node1.api.clone();
        let witness = node2.api.clone();

        let governance_id =
            create_and_authorize_governance(&owner, vec![&witness]).await;

        // sn1: miembro + schema Example (A) + testigo de gobernanza.
        let json = json!({
            "members": {"add": [{"name": "AveNode2", "key": witness.public_key()}]},
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
            }]},
            "roles": {
                "governance": {"add": {"witness": ["AveNode2"]}},
            },
        });
        emit_fact(&owner, governance_id.clone(), json, true).await.unwrap();
        let _ = get_subject(&owner, governance_id.clone(), Some(1), true)
            .await
            .unwrap();

        // sn2: roles del schema.
        let json = json!({
            "roles": {"schema": [{
                "schema_id": "Example",
                "add": {
                    "evaluator": [{"name": "Owner", "namespace": []}],
                    "validator": [{"name": "Owner", "namespace": []}],
                    "creator": [
                        {"name": "Owner", "namespace": [], "quantity": "infinity"},
                        {"name": "AveNode2", "namespace": [], "quantity": "infinity"},
                    ],
                    "issuer": [{"name": "Owner", "namespace": []}],
                    "witness": [{"name": "AveNode2", "namespace": []}],
                },
            }]},
        });
        emit_fact(&owner, governance_id.clone(), json, true).await.unwrap();
        let _ = get_subject(&owner, governance_id.clone(), Some(2), true)
            .await
            .unwrap();

        // Change a contrato invalido: aborta, no deja sn.
        let json = json!({
            "schemas": {"change": [{
                "actual_id": "Example",
                "new_contract": INVALID_EXAMPLE_CONTRACT,
            }]},
        });
        emit_fact(&owner, governance_id.clone(), json, true).await.unwrap();

        // El siguiente add (Third) commitea como sn3: el abort
        // no atasca la gobernanza.
        let json = json!({
            "schemas": {"add": [{
                "id": "Third",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
            }]},
        });
        emit_fact(&owner, governance_id.clone(), json, true).await.unwrap();
        let state = get_subject(&owner, governance_id.clone(), Some(3), true)
            .await
            .unwrap();
        assert_eq!(state.sn, 3);
        let gov = governance_properties(state.properties);
        assert!(gov.schemas.contains_key(&SchemaType::Type("Third".to_owned())));

        node_running(&owner).await.unwrap();
        node_running(&witness).await.unwrap();
    })
    .await
    .expect("test overran its 60s budget");
}

#[test(tokio::test)]
// Salto de gov_version con fallidas en medio: el tracker emite,
// la gov avanza (change ok, dos fallidas que congelan version,
// dos miembros) y el tracker vuelve a emitir bajo la version
// nueva. Presupuesto de 60s.
async fn test_gov_version_skip_with_failures_in_between() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let (node1, mut dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            always_accept: true,
            ..Default::default()
        })
        .await;
        node_running(&node1.api).await.unwrap();
        let peer1 = RoutingNode {
            peer_id: node1.api.peer_id().to_string(),
            address: vec![node1.listen_address.clone()],
        };
        let (node2, mut new_dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!(
                "/memory/{}",
                PORT_COUNTER.fetch_add(1, Ordering::SeqCst)
            ),
            peers: vec![peer1],
            always_accept: true,
            ..Default::default()
        })
        .await;
        dirs.append(&mut new_dirs);
        node_running(&node2.api).await.unwrap();

        let owner = node1.api.clone();
        let witness = node2.api.clone();

        let governance_id =
            create_and_authorize_governance(&owner, vec![&witness]).await;

        // sn1: miembro + schema Example (A) + testigo.
        let json = json!({
            "members": {"add": [{"name": "AveNode2", "key": witness.public_key()}]},
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
                "viewpoints": ["agua", "basura"],
            }]},
            "roles": {
                "governance": {"add": {"witness": ["AveNode2"]}},
            },
        });
        emit_fact(&owner, governance_id.clone(), json, true).await.unwrap();
        let state =
            get_subject(&owner, governance_id.clone(), Some(1), true)
                .await
                .unwrap();
        assert_eq!(governance_properties(state.properties).version, 1);

        // sn2: roles del schema.
        let json = json!({
            "roles": {"schema": [{
                "schema_id": "Example",
                "add": {
                    "evaluator": [{"name": "Owner", "namespace": []}],
                    "validator": [{"name": "Owner", "namespace": []}],
                    "creator": [
                        {"name": "Owner", "namespace": [], "quantity": "infinity"},
                        {"name": "AveNode2", "namespace": [], "quantity": "infinity"},
                    ],
                    "issuer": [{"name": "Owner", "namespace": []}],
                    "witness": [{"name": "AveNode2", "namespace": []}],
                },
            }]},
        });
        emit_fact(&owner, governance_id.clone(), json, true).await.unwrap();
        let state =
            get_subject(&owner, governance_id.clone(), Some(2), true)
                .await
                .unwrap();
        assert_eq!(governance_properties(state.properties).version, 2);

        // Tracker + fact bajo v2.
        let (tracker_id, ..) =
            create_subject(&owner, governance_id.clone(), "Example", "", true)
                .await
                .unwrap();
        emit_fact(&owner, tracker_id.clone(), json!({"ModOne": {"data": 10}}), true)
            .await
            .unwrap();
        let _ = get_subject(&owner, tracker_id.clone(), Some(1), true)
            .await
            .unwrap();

        // sn3: change A -> V2 (v2 -> v3).
        let json = json!({
            "schemas": {"change": [{
                "actual_id": "Example",
                "new_contract": EXAMPLE_CONTRACT_V2,
            }]},
        });
        emit_fact(&owner, governance_id.clone(), json, true).await.unwrap();
        let state =
            get_subject(&owner, governance_id.clone(), Some(3), true)
                .await
                .unwrap();
        assert_eq!(governance_properties(state.properties).version, 3);

        // sn4: change a schema inexistente (falla, congela v3).
        let json = json!({
            "schemas": {"change": [{
                "actual_id": "NotASchema",
                "new_initial_value": {"one": 1},
            }]},
        });
        emit_fact(&owner, governance_id.clone(), json, true).await.unwrap();
        let state =
            get_subject(&owner, governance_id.clone(), Some(4), true)
                .await
                .unwrap();
        assert_eq!(
            governance_properties(state.properties).version,
            3,
            "failed event must freeze the version"
        );

        // sn5: add duplicado (falla, congela v3).
        let json = json!({
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
                "viewpoints": ["agua", "basura"],
            }]},
        });
        emit_fact(&owner, governance_id.clone(), json, true).await.unwrap();
        let state =
            get_subject(&owner, governance_id.clone(), Some(5), true)
                .await
                .unwrap();
        assert_eq!(
            governance_properties(state.properties).version,
            3,
            "failed event must freeze the version"
        );

        // Dos miembros (v3 -> v4 -> v5).
        for name in ["Charlie", "Dave"] {
            let member_key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
                .public_key()
                .to_string();
            let json = json!({
                "members": {"add": [{"name": name, "key": member_key}]},
            });
            emit_fact(&owner, governance_id.clone(), json, true)
                .await
                .unwrap();
        }
        let state =
            get_subject(&owner, governance_id.clone(), Some(7), true)
                .await
                .unwrap();
        assert_eq!(governance_properties(state.properties).version, 5);

        // El tracker vuelve a emitir: corre V2 bajo v5 (salto
        // v2 -> v5 con dos fallidas en medio).
        emit_fact(&owner, tracker_id.clone(), json!({"ModOne": {"data": 11}}), true)
            .await
            .unwrap();
        let state = get_subject(&owner, tracker_id.clone(), Some(2), true)
            .await
            .unwrap();
        assert_eq!(state.properties, json!({"one": 11, "two": 0, "three": 0}));
        // V2 acepta three = 50 (A lo rechaza).
        emit_fact(&owner, tracker_id.clone(), json!({"ModThree": {"data": 50}}), true)
            .await
            .unwrap();
        let state = get_subject(&owner, tracker_id.clone(), Some(3), true)
            .await
            .unwrap();
        assert_eq!(state.properties, json!({"one": 11, "two": 0, "three": 50}));

        node_running(&owner).await.unwrap();
        node_running(&witness).await.unwrap();
    })
    .await
    .expect("test overran its 60s budget");
}

/// End-to-end for report item 45: a schema id with path separators
/// must change nothing. The event itself is recorded like any failed
/// event (sn advances), but the hostile id never lands in state, so
/// it can never reach staging/artifact paths. The compiler refuses
/// it before building (`resolve_compile_targets` votes `Error`, no
/// cargo runs) and a refused compilation skips evaluation straight
/// to validation; the join sites fail closed on top. This suite runs
/// `always_accept` (auto-approval ignores verdicts), so what the
/// test asserts is the state after commit — no schema added —
/// while a valid schema still lands (rejection poisons nothing).
/// Walks this process' test contracts roots and fails on any path
/// carrying the hostile marker: with the fix, a refused schema never
/// reaches staging or artifact directories.
fn assert_no_hostile_artifacts() {
    let prefix = format!("ave-test-contracts-{}-", std::process::id());
    let mut roots = vec![];
    if let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(&prefix) {
                roots.push(entry.path());
            }
        }
    }
    assert!(
        !roots.is_empty(),
        "expected test contracts roots under the temp dir"
    );
    let mut stack = roots;
    while let Some(path) = stack.pop() {
        let name = path.to_string_lossy().into_owned();
        assert!(
            !name.contains("outside"),
            "hostile artifact escaped contracts root: {name}"
        );
        if path.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&path) {
                stack.extend(entries.flatten().map(|e| e.path()));
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_schema_id_fails_without_state_change() {
    tokio::time::timeout(Duration::from_secs(300), async {
        let (nodes, _dirs) =
            create_nodes_and_connections(CreateNodesAndConnectionsConfig {
                bootstrap: vec![vec![]],
                always_accept: true,
                ..Default::default()
            })
            .await;
        let owner = &nodes[0].api;

        let governance_id =
            create_and_authorize_governance(owner, vec![]).await;

        // Would escape `contracts_path` if ever joined into a
        // staging/artifact name.
        let hostile = json!({
            "schemas": {
                "add": [
                    {
                        "id": "x/../../outside",
                        "contract": EXAMPLE_CONTRACT,
                        "initial_value": {
                            "one": 0,
                            "two": 0,
                            "three": 0
                        }
                    }
                ]
            },
        });
        let request_id =
            emit_fact(owner, governance_id.clone(), hostile, false)
                .await
                .unwrap();
        wait_request(owner, request_id).await.unwrap();

        // The event is recorded like any failed event (sn advances),
        // but the state must not change: no schema added.
        let state = get_subject(owner, governance_id.clone(), None, true)
            .await
            .unwrap();
        assert_eq!(state.sn, 1, "the failed event is still recorded");
        let gov = governance_properties(state.properties.clone());
        assert!(
            gov.schemas.is_empty(),
            "hostile schema id must change nothing, got {:?}",
            gov.schemas
                .keys()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        );

        // The compiler refused it before touching the filesystem: no
        // staging or artifact directory for the hostile id may exist
        // anywhere under this process' contracts roots (a full
        // pre-fix run left `/tmp/outside_<hash>/` with compiled wasm
        // behind — that is the escape this test guards).
        assert_no_hostile_artifacts();

        // Never usable: no tracker can be created under it.
        create_subject(
            owner,
            governance_id.clone(),
            "x/../../outside",
            "",
            false,
        )
        .await
        .expect_err("tracker under a rejected schema id must fail");

        // Item 42: a dot is path-safe but not actor-safe. The schema
        // id is valid for governance and passes the filesystem gate,
        // yet no `{id}_contract_compiler` / `{id}_evaluation` /
        // `{id}_validation` actor can ever be created for it, so the
        // compiler refuses it the same way: recorded, no state
        // change, no tracker, node stays healthy.
        let dotted = json!({
            "schemas": {
                "add": [
                    {
                        "id": "orders.v1",
                        "contract": EXAMPLE_CONTRACT,
                        "initial_value": {
                            "one": 0,
                            "two": 0,
                            "three": 0
                        }
                    }
                ]
            },
        });
        let request_id = emit_fact(owner, governance_id.clone(), dotted, false)
            .await
            .unwrap();
        wait_request(owner, request_id).await.unwrap();
        let state = get_subject(owner, governance_id.clone(), None, true)
            .await
            .unwrap();
        assert_eq!(state.sn, 2, "the refused event is still recorded");
        let gov = governance_properties(state.properties.clone());
        assert!(
            gov.schemas.is_empty(),
            "dotted schema id must change nothing, got {:?}",
            gov.schemas
                .keys()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        );
        create_subject(owner, governance_id.clone(), "orders.v1", "", false)
            .await
            .expect_err("tracker under a dotted schema id must fail");

        // The node stays healthy: a valid schema still lands.
        let valid = json!({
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
        });
        let request_id = emit_fact(owner, governance_id.clone(), valid, false)
            .await
            .unwrap();
        wait_request(owner, request_id.clone()).await.unwrap();
        let terminal = owner.get_request_state(request_id).await.unwrap().state;
        assert!(
            matches!(terminal, RequestState::Finish),
            "valid schema must still apply, got {terminal:?}"
        );
        let state = get_subject(owner, governance_id.clone(), None, true)
            .await
            .unwrap();
        let gov = governance_properties(state.properties.clone());
        assert!(
            gov.schemas
                .contains_key(&SchemaType::Type("Example".to_owned())),
            "valid schema must persist after hostile refusal"
        );
    })
    .await
    .expect("test overran its 300s budget");
}

/// Approvals listing covers every governance with stable paging
/// (BR22-01): the per-governance fan-out runs in parallel instead of
/// holding the central handler for the whole sweep, but the collected
/// set is identical and pages follow the same order. Bounded by
/// timeout: the listing must answer even with a slow approver.
#[test(tokio::test)]
async fn approvals_listing_covers_all_governances_paged() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let (mut nodes, dirs) =
            create_nodes_and_connections(CreateNodesAndConnectionsConfig {
                bootstrap: vec![vec![]],
                addressable: vec![vec![0]],
                always_accept: true,
                ..Default::default()
            })
            .await;
        let owner = nodes[0].api.clone();
        let alice = nodes[1].api.clone();

        for _ in 0..2 {
            let governance_id =
                create_and_authorize_governance(&owner, vec![&alice]).await;
            let config = json!({
                "members": {"add": [{
                    "name": "Alice",
                    "key": alice.public_key(),
                }]},
                "schemas": {"add": [{
                    "id": "Example",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {"one": 0, "two": 0, "three": 0},
                }]},
                "roles": {
                    "governance": {
                        "add": {"witness": ["Alice"]},
                    },
                    "schema": [{
                        "schema_id": "Example",
                        "add": {
                            "evaluator": [
                                {"name": "Owner", "namespace": []}
                            ],
                            "validator": [
                                {"name": "Owner", "namespace": []}
                            ],
                            "creator": [{
                                "name": "Alice",
                                "namespace": [],
                                "quantity": "infinity",
                            }],
                            "issuer": [{
                                "name": "Alice",
                                "namespace": [],
                            }],
                        },
                    }],
                },
            });
            emit_fact(&owner, governance_id.clone(), config, true)
                .await
                .unwrap();
            let gov_sn = get_subject(&owner, governance_id.clone(), None, true)
                .await
                .unwrap()
                .sn;
            alice.update_subject(governance_id.clone()).await.unwrap();
            get_subject(&alice, governance_id.clone(), Some(gov_sn), true)
                .await
                .unwrap();
            create_subject(&alice, governance_id, "Example", "", true)
                .await
                .unwrap();
        }

        // One stored approval per governance, same set on repeat
        // calls, pages split it without loss or reorder.
        let full = owner.get_approvals(None, 10, 0).await.unwrap();
        assert_eq!(full.len(), 2);
        let again = owner.get_approvals(None, 10, 0).await.unwrap();
        assert_eq!(
            full.iter()
                .map(|item| item.request_id.clone())
                .collect::<Vec<_>>(),
            again
                .iter()
                .map(|item| item.request_id.clone())
                .collect::<Vec<_>>(),
        );
        let first = owner.get_approvals(None, 1, 0).await.unwrap();
        let second = owner.get_approvals(None, 1, 1).await.unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
        assert_eq!(first[0].request_id, full[0].request_id);
        assert_eq!(second[0].request_id, full[1].request_id);

        for node in nodes.iter_mut() {
            node.token.cancel();
        }
        join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut()))
            .await;
        drop(nodes);
        drop(dirs);
    })
    .await
    .expect("approvals listing hung");
}

// Auth governance copies are supervised to the offered
// SN. Single witness, no periodic sync to mask the fault.
#[test(tokio::test)]
async fn gov_copy_auth_req_lost_retries_to_tip() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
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
    emit_fact(
        &owner,
        governance_id.clone(),
        serde_json::json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;

    learner
        .test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::DistributionLedgerReq,
            peer: None,
            remaining: Some(1),
            action: FaultAction::Hold,
        })
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    let state = get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();
    assert_eq!(state.sn, tip);
    let held = learner.test_held_outbound().await.unwrap();
    let held_reqs = held
        .iter()
        .filter(|m| {
            matches!(&m.message, ActorMessage::DistributionLedgerReq { .. })
        })
        .count();
    assert_eq!(held_reqs, 1, "first request must stay held, copy via retry");

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

// Lost first ledger response is retried to the tip.
#[test(tokio::test)]
async fn gov_copy_auth_res_lost_retries_to_tip() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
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
    emit_fact(
        &owner,
        governance_id.clone(),
        serde_json::json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;

    owner
        .test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::DistributionLedgerRes,
            peer: Some(learner_key.clone()),
            remaining: Some(1),
            action: FaultAction::Hold,
        })
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    let state = get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();
    assert_eq!(state.sn, tip);
    let held = owner.test_held_outbound().await.unwrap();
    let held_res = held
        .iter()
        .filter(|m| {
            matches!(&m.message, ActorMessage::DistributionLedgerRes { .. })
        })
        .count();
    assert_eq!(held_res, 1, "first response must stay held, copy via retry");

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

// Authentic prefix with premature is_all is partial,
// the copy continues to the offered tip once real traffic flows.
#[test(tokio::test)]
async fn gov_copy_premature_is_all_treated_as_partial() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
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
    emit_fact(
        &owner,
        governance_id.clone(),
        serde_json::json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D", "E", "F"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(tip >= 6, "need a multi-batch tip, got {tip}");

    owner
        .test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::DistributionLedgerRes,
            peer: Some(learner_key.clone()),
            remaining: None,
            action: FaultAction::Drop,
        })
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();

    let mut prefix = Vec::new();
    for sn in 0..=2 {
        prefix.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    learner
        .test_inject_inbound(
            NetworkMessage::new(
                ComunicateInfo {
                    request_id: String::new(),
                    version: 0,
                    receiver: learner_key.clone(),
                    receiver_actor: "/user/node/distributor".to_owned(),
                },
                ActorMessage::DistributionLedgerRes {
                    ledger: prefix,
                    is_all: true,
                    transfer_event: None,
                    expected_governance_id: Some(governance_id.clone()),
                },
            ),
            &owner_key,
        )
        .await
        .unwrap();
    get_subject(&learner, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    // The tip being visible only proves the apply: wait until the
    // copy attempt itself closes, so the no-acquisition verdict below
    // is read after the fallback decision ran, never before it.
    for _ in 0..300 {
        if learner.test_active_attempts_len().await.unwrap_or(1) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        learner.test_active_attempts_len().await.unwrap(),
        0,
        "the refused batch must leave no attempt in flight"
    );
    for _ in 0..30 {
        assert_eq!(
            learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .unwrap(),
            0,
            "deferred acquisition stays blocked below the offered tip"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    owner.test_clear_faults().await.unwrap();
    let state = get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();
    assert_eq!(state.sn, tip);
    let start = tokio::time::Instant::now();
    loop {
        let count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap();
        if count >= 1 {
            assert_eq!(count, 1, "certified tip triggers acquisition once");
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "certified tip never triggered deferred acquisition"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

// Control: prefix with is_all false continues normally to the tip.
#[test(tokio::test)]
async fn gov_copy_partial_is_all_false_continues_to_tip() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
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
    emit_fact(
        &owner,
        governance_id.clone(),
        serde_json::json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D", "E", "F"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;

    owner
        .test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::DistributionLedgerRes,
            peer: Some(learner_key.clone()),
            remaining: None,
            action: FaultAction::Hold,
        })
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();

    let mut prefix = Vec::new();
    for sn in 0..=2 {
        prefix.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    learner
        .test_inject_inbound(
            NetworkMessage::new(
                ComunicateInfo {
                    request_id: String::new(),
                    version: 0,
                    receiver: learner_key.clone(),
                    receiver_actor: "/user/node/distributor".to_owned(),
                },
                ActorMessage::DistributionLedgerRes {
                    ledger: prefix,
                    is_all: false,
                    transfer_event: None,
                    expected_governance_id: Some(governance_id.clone()),
                },
            ),
            &owner_key,
        )
        .await
        .unwrap();
    get_subject(&learner, governance_id.clone(), Some(2), true)
        .await
        .unwrap();

    owner.test_release_held().await.unwrap();
    let state = get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();
    assert_eq!(state.sn, tip);

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

// Termination by ledger SN, not properties.version.
// Trailing failed events freeze the version while the SN advances;
// the supervised copy must still reach the SN tip.
#[test(tokio::test)]
async fn gov_copy_failed_events_terminate_by_sn_not_version() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    for message in [
        FaultMessage::DistributionLastEventReq,
        FaultMessage::DistributionLastEventRes,
    ] {
        owner
            .test_install_fault(FaultRule {
                direction: FaultDirection::Outbound,
                message,
                peer: Some(PublicKey::from_str(learner.public_key()).unwrap()),
                remaining: None,
                action: FaultAction::Drop,
            })
            .await
            .unwrap();
    }
    emit_fact(
        &owner,
        governance_id.clone(),
        serde_json::json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    let key_a = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();
    emit_fact(
        &owner,
        governance_id.clone(),
        serde_json::json!({"members": {"add": [{"name": "A", "key": key_a}]}}),
        true,
    )
    .await
    .unwrap();
    emit_fact(
        &owner,
        governance_id.clone(),
        serde_json::json!({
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
    // Two trailing failures: unknown schema change and duplicate add.
    // Both record SN without moving properties.version.
    emit_fact(
        &owner,
        governance_id.clone(),
        serde_json::json!({"schemas": {"change": [{
            "actual_id": "NotASchema",
            "new_initial_value": {"one": 1},
        }]}}),
        true,
    )
    .await
    .unwrap();
    emit_fact(
        &owner,
        governance_id.clone(),
        serde_json::json!({"schemas": {"add": [{
            "id": "Example",
            "contract": EXAMPLE_CONTRACT,
            "initial_value": {"one": 0, "two": 0, "three": 0},
        }]}}),
        true,
    )
    .await
    .unwrap();

    let owner_state = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap();
    let tip = owner_state.sn;
    let version = governance_properties(owner_state.properties).version;
    assert!(
        tip > version,
        "trailing failures must split SN {tip} from version {version}"
    );

    learner
        .test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message: FaultMessage::DistributionLedgerReq,
            peer: None,
            remaining: Some(1),
            action: FaultAction::Hold,
        })
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    let learner_state =
        get_subject(&learner, governance_id.clone(), Some(tip), true)
            .await
            .unwrap();
    assert_eq!(learner_state.sn, tip);
    assert_eq!(
        governance_properties(learner_state.properties).version,
        version,
    );
    let held = learner.test_held_outbound().await.unwrap();
    let held_reqs = held
        .iter()
        .filter(|m| {
            matches!(&m.message, ActorMessage::DistributionLedgerReq { .. })
        })
        .count();
    assert_eq!(held_reqs, 1, "first request must stay held, copy via retry");

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// The periodic version sync must notice a trailing failed event:
/// the peer answers the same version with a higher ledger tip, so
/// the learner fetches from its own SN instead of certifying idle.
/// The wire keeps the old version-only answer and adds an explicit
/// version-plus-tip answer; a lower version alone never fetches.
#[test(tokio::test)]
async fn governance_sync_discovers_failed_event_with_unchanged_version() {
    assert_eq!(
        NetworkMessage::required_wire_version(
            &ActorMessage::GovernanceVersionRes { version: 1 }
        ),
        1,
        "the legacy version-only answer stays a v1 message"
    );
    assert_eq!(
        NetworkMessage::required_wire_version(
            &ActorMessage::GovernanceVersionResV2 { version: 1, sn: 2 }
        ),
        2,
        "the version-plus-tip answer is an explicit v2 message"
    );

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
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    // No pushes to the learner from here on: the trailing failure
    // must arrive through the periodic version sync, never seeded.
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    let synced = get_subject(&learner, governance_id.clone(), None, true)
        .await
        .unwrap();
    let version = governance_properties(synced.properties).version;
    let base_sn = synced.sn;

    // A trailing failure records SN without moving the version.
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({"schemas": {"change": [{
            "actual_id": "NotASchema",
            "new_initial_value": {"one": 1},
        }]}}),
        true,
    )
    .await
    .unwrap();
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert_eq!(tip, base_sn + 1, "the failure must extend the tip by one");
    assert_eq!(
        governance_properties(
            get_subject(&owner, governance_id.clone(), None, true)
                .await
                .unwrap()
                .properties
        )
        .version,
        version,
        "the failure must leave the version unchanged"
    );

    // The next periodic round answers the same version with a higher
    // tip, so the learner pulls from its own SN and converges.
    let advanced =
        get_subject(&learner, governance_id.clone(), Some(tip), true)
            .await
            .unwrap();
    assert_eq!(advanced.sn, tip);
    assert_eq!(
        governance_properties(advanced.properties).version,
        version,
        "converging on a failure must not move the version"
    );

    // One full sync round of stability: equal-or-behind peers fetch
    // nothing and move neither tip nor version. Hold every new pull so
    // the assertion measures requests, not merely a lack of SN changes.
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
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let state = get_subject(&learner, governance_id.clone(), None, true)
            .await
            .unwrap();
        assert_eq!(state.sn, tip, "no spurious fetch past the tip");
        assert_eq!(
            governance_properties(state.properties).version,
            version,
            "no spurious version move at the tip"
        );
    }
    let spurious = learner
        .test_held_outbound()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|message| {
            matches!(
                message.message,
                ActorMessage::DistributionLedgerReq { .. }
            )
        })
        .count();
    assert_eq!(spurious, 0, "an idle round must not fetch again");

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// Waits until this node parked an exhausted `Auth` retry round,
/// polling observable barrier state with a bounded budget instead
/// of timing assumptions.
async fn wait_update_retry_exhausted(api: &Api) {
    let mut last: u64 = 0;
    for _ in 0..450 {
        last = api
            .test_update_retry_exhausted_hold_count()
            .await
            .expect("retry exhausted hold must be readable");
        if last >= 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no supervised retry round ever parked at exhaustion, last={last}");
}

/// Waits until the deferred acquisition trigger count reaches at
/// least `want`, polling observable registry state with a bounded
/// budget instead of timing assumptions.
async fn wait_deferred_count(
    api: &Api,
    governance_id: DigestIdentifier,
    want: u64,
) {
    let mut last: u64 = 0;
    for _ in 0..300 {
        last = api
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("deferred count must be readable");
        if last >= want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("deferred count never reached {want}, last={last}");
}

/// Reads the newest round among this node's held ledger requests:
/// retries advance the generation, so the maximum names the live
/// supervised round.
async fn newest_held_request_round(api: &Api) -> u64 {
    let mut round = 0u64;
    for _ in 0..300 {
        let held = api
            .test_held_outbound()
            .await
            .expect("held outbound must be readable");
        let mut seen = false;
        for message in held {
            if let ActorMessage::DistributionLedgerReq { .. } = message.message
            {
                seen = true;
                round = round.max(message.info.version);
            }
        }
        if seen {
            return round;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no held ledger request names the live round");
}

async fn release_request_generation(
    api: &Api,
    governance_id: &DigestIdentifier,
    generation: u64,
) {
    for _ in 0..300 {
        if api
            .test_release_held_ledger_request(governance_id.clone(), generation)
            .await
            .expect("held request release must be readable")
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("held request generation {generation} never appeared");
}

/// Releases two genuine responses to old supervised requests, then
/// delivers only the selected generation. The other response and all
/// unused requests are discarded before the decision is awaited.
async fn release_real_old_response(
    api: &Api,
    governance_id: &DigestIdentifier,
    inject_tip: u64,
    generation: u64,
) {
    assert!(
        generation == 1 || generation == 2,
        "fixture retains exactly generations 1 and 2, got {generation}"
    );
    api.test_install_fault(FaultRule {
        direction: FaultDirection::Inbound,
        message: FaultMessage::DistributionLedgerRes,
        peer: None,
        remaining: None,
        action: FaultAction::Hold,
    })
    .await
    .unwrap();
    for old in [1, 2] {
        release_request_generation(api, governance_id, old).await;
    }
    let mut observed = Vec::new();
    for _ in 0..300 {
        observed = api
            .test_held_ledger_response_rounds(governance_id.clone())
            .await
            .expect("held responses must be readable");
        observed.sort_unstable();
        let expected = vec![
            (1, Some(inject_tip), (inject_tip + 1) as usize),
            (2, Some(inject_tip), (inject_tip + 1) as usize),
        ];
        if observed == expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        observed,
        vec![
            (1, Some(inject_tip), (inject_tip + 1) as usize),
            (2, Some(inject_tip), (inject_tip + 1) as usize),
        ],
        "two real old responses must preserve their generations and tip"
    );
    assert!(
        api.test_release_held_ledger_response(
            governance_id.clone(),
            generation,
        )
        .await
        .expect("held response release must be readable"),
        "real response generation {generation} must be released"
    );
    let remaining = api
        .test_held_ledger_response_rounds(governance_id.clone())
        .await
        .expect("remaining responses must be readable");
    let other = if generation == 1 { 2 } else { 1 };
    assert_eq!(
        remaining,
        vec![(other, Some(inject_tip), (inject_tip + 1) as usize)],
        "only the selected response may leave the hold"
    );
    api.test_clear_held_outbound().await.unwrap();
}

/// Injects an authentic governance batch as a complete response,
/// addressed to the node-level distributor like any pull response.
async fn inject_gov_batch(
    api: &Api,
    from: &PublicKey,
    governance_id: DigestIdentifier,
    ledger: Vec<Ledger>,
    is_all: bool,
    round: u64,
) {
    inject_gov_batch_to(
        api,
        from,
        governance_id,
        ledger,
        is_all,
        round,
        "/user/node/distributor".to_owned(),
    )
    .await;
}

async fn inject_gov_batch_to(
    api: &Api,
    from: &PublicKey,
    governance_id: DigestIdentifier,
    ledger: Vec<Ledger>,
    is_all: bool,
    round: u64,
    receiver_actor: String,
) {
    let receiver =
        PublicKey::from_str(api.public_key()).expect("node public key");
    let message = NetworkMessage::new(
        ComunicateInfo {
            request_id: String::new(),
            version: round,
            receiver,
            receiver_actor,
        },
        ActorMessage::DistributionLedgerRes {
            ledger,
            is_all,
            transfer_event: None,
            expected_governance_id: Some(governance_id),
        },
    );
    api.test_inject_inbound(message, from).await.unwrap();
}

/// Applies the real SN0–1 prefix to create the contract register and
/// its deferred markers. The measured batch still contributes SN2+.
async fn seed_pending_markers(
    owner: &Api,
    learner: &Api,
    governance_id: &DigestIdentifier,
    generation: u64,
    worker_path: &str,
    label: &str,
) -> Vec<String> {
    let mut prefix = Vec::new();
    for sn in 0..=1 {
        prefix.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .expect("prefix event must be readable"),
        );
    }
    inject_gov_batch_to(
        learner,
        &PublicKey::from_str(owner.public_key()).expect("owner public key"),
        governance_id.clone(),
        prefix,
        true,
        generation,
        worker_path.to_owned(),
    )
    .await;
    get_subject(learner, governance_id.clone(), Some(1), true)
        .await
        .expect("prefix must apply before marker reads");
    // This marker matches no schema: the production acquisition pass
    // clears it without fetching, making baseline cleanup observable.
    learner
        .test_set_governance_acquisition_pending(
            governance_id.clone(),
            "deferred-cleanup-probe".to_owned(),
            true,
        )
        .await
        .unwrap();
    let mut last = Vec::new();
    for _ in 0..100 {
        last = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must be readable after genesis");
        if !last.is_empty() {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "{label}: prefix must create non-empty markers before injection, got {last:?}"
    );
}

/// A `DistributionDone` accepted before the stop must still certify
/// the tip: the exhausted `Auth` round parks, the final response is
/// applied and enqueued, and releasing the stop drains the completion
/// into exactly one deferred acquisition.
#[test(tokio::test)]
async fn gov_copy_distribution_done_survives_retry_exhaustion_stop() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
    // No pushes to the learner from here on: it must stay empty so
    // every sweep below is a genuine pull with a live request.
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(
        learner
            .get_subject_state(governance_id.clone())
            .await
            .is_err(),
        "the learner starts empty so no prior acquisition exists"
    );

    // Every ledger request stays held: retries keep firing while no
    // response ever lands, until the last retry round parks.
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;

    // The final response carries the live round: applying it enqueues
    // the completion before the stop runs.
    let mut ledger = Vec::new();
    for sn in 0..=tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round,
    )
    .await;
    get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();

    wait_deferred_count(&learner, governance_id.clone(), 1).await;
    assert_eq!(
        learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap(),
        1,
        "the drained completion certifies the tip exactly once"
    );
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "the certified round stops instead of lingering"
    );
    // Stability after the stop: no second acquisition and no
    // resurrection while quiescent.
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .unwrap(),
            1,
            "no second acquisition may appear while quiescent"
        );
        assert!(
            !learner
                .test_update_alive(governance_id.clone())
                .await
                .unwrap(),
            "the stopped round must stay stopped while quiescent"
        );
    }

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// Same exhausted-round race with a previous-generation batch: the
/// round parks after reading a short tip, the final batch lands with
/// the older generation and the stop drains its completion. The tip
/// already covers the target, so the stale completion must certify
/// exactly once instead of being dropped silently. Non-service
/// nodes have no periodic idle to repair the markers.
#[test(tokio::test)]
async fn gov_copy_stale_generation_done_certifies_reached_target() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
    // No pushes to the learner from here on: it must stay empty so
    // every sweep below is a genuine pull with a live request.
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(
        learner
            .get_subject_state(governance_id.clone())
            .await
            .is_err(),
        "the learner starts empty so no prior acquisition exists"
    );

    // Every ledger request stays held: retries keep firing while no
    // response ever lands, until the last retry round parks.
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;
    assert!(
        round >= 1,
        "a previous generation must exist, got round {round}"
    );

    // The final batch lands with the previous generation: applying it
    // reaches the tip, but its completion is stale for the live
    // round. The re-check must still certify exactly once.
    let mut ledger = Vec::new();
    for sn in 0..=tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round - 1,
    )
    .await;
    get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();

    wait_deferred_count(&learner, governance_id.clone(), 1).await;
    assert_eq!(
        learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap(),
        1,
        "the stale completion must certify the reached tip exactly once"
    );
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "the certified round stops instead of lingering"
    );
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .unwrap(),
            1,
            "no second acquisition may appear while quiescent"
        );
        assert!(
            !learner
                .test_update_alive(governance_id.clone())
                .await
                .unwrap(),
            "the stopped round must stay stopped while quiescent"
        );
    }

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

async fn wait_update_stop(api: &Api, subject: &DigestIdentifier, label: &str) {
    for _ in 0..300 {
        let alive = api
            .test_update_alive(subject.clone())
            .await
            .expect("update liveness must be readable");
        if !alive {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{label}: updater never stopped");
}

async fn wait_pending_target(
    api: &Api,
    subject: &DigestIdentifier,
    target: u64,
    label: &str,
) {
    for _ in 0..300 {
        if api
            .test_update_pending_target(subject.clone())
            .await
            .expect("pending target must be readable")
            == Some(Some(target))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{label}: pending target never pinned {target}");
}

#[derive(Clone, Copy)]
enum Boundary {
    Below,
    At,
    Above,
}

async fn run_stale_boundary_case(
    boundary: Boundary,
    expect_count: u64,
    label: &str,
) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;
    // Pin the real supervised target first, then build each case
    // around it: Below applies under it, At reaches it, Above applies
    // past it with an authentic owner event the helper never writes.
    let target = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    wait_pending_target(&learner, &governance_id, target, label).await;
    if matches!(boundary, Boundary::Above) {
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
            }),
            true,
        )
        .await
        .unwrap();
    }
    let last = match boundary {
        Boundary::Below => target - 1,
        Boundary::At => target,
        Boundary::Above => target + 1,
    };
    let mut ledger = Vec::new();
    for sn in 0..=last {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round - 1,
    )
    .await;
    // Prove the stale generation was really processed before any
    // verdict: the batch must be applied and its copy decision
    // recorded with the injected generation, late and without
    // fallback. A missing injection cannot satisfy this barrier.
    if matches!(boundary, Boundary::Below) {
        get_subject(&learner, governance_id.clone(), Some(last), true)
            .await
            .expect("stale below must apply before the verdict");
    }
    let mut last_decision = None;
    for _ in 0..100 {
        let decisions = learner
            .test_copy_decisions_with_worker(governance_id.clone(), last)
            .await
            .expect("copy decisions must be readable");
        if let Some(found) =
            decisions
                .iter()
                .find(|(generation, worker, _, late, fallback)| {
                    *generation == round - 1
                        && worker.ends_with("/user/node/distributor")
                        && *late
                        && !fallback
                })
        {
            last_decision = Some(found.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (decision_generation, _, decision_notified, _, _) = last_decision
        .expect("stale batch must decide without fallback, no matching decision observed");
    assert_eq!(
        decision_generation,
        round - 1,
        "{label}: the decision must name the injected stale generation"
    );
    assert!(
        decision_notified,
        "{label}: the parked updater must still be reachable"
    );
    // Prove the injected generation matches the stale round: the
    // held request generation must still name the live round.
    let held_round = newest_held_request_round(&learner).await;
    assert_eq!(
        held_round, round,
        "{label}: stale round mismatch, got {held_round} want {round}"
    );
    if expect_count > 0 {
        get_subject(&learner, governance_id.clone(), Some(last), true)
            .await
            .expect("applied tip must be readable");
    }
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    if expect_count > 0 {
        // Wait for the real stop first, then prove the certify path ran:
        // only the updater's certification clears the pending target.
        // Poll it bounded so a missing certification fails here with the
        // last state instead of hiding behind the count wait.
        wait_update_stop(&learner, &governance_id, label).await;
        let mut cleared_target = None;
        for _ in 0..100 {
            cleared_target = learner
                .test_update_pending_target(governance_id.clone())
                .await
                .expect("pending target must stay readable");
            if cleared_target == Some(None) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            cleared_target,
            Some(None),
            "{label}: certifying must clean the pending target, got {cleared_target:?}"
        );
        wait_deferred_count(&learner, governance_id.clone(), expect_count)
            .await;
        let cleared_markers = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must be readable");
        assert!(
            cleared_markers.is_empty(),
            "{label}: certifying must clear pending markers, got {cleared_markers:?}"
        );
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                learner
                    .test_deferred_acquisition_count(governance_id.clone())
                    .await
                    .expect("stable count must be readable"),
                expect_count,
                "{label} must stay at exactly {expect_count} while quiescent"
            );
            assert!(
                !learner
                    .test_update_alive(governance_id.clone())
                    .await
                    .expect("liveness must stay readable"),
                "{label} must stay stopped while quiescent"
            );
        }
        let requesters = learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable");
        assert!(
            requesters.is_empty(),
            "{label}: no auxiliary requesters may survive, got {requesters:?}"
        );
        node_running(&learner).await.unwrap();
    } else {
        // Negative: wait for the stop first, then prove the zero stays
        // while stopped, with markers and target conserved (never
        // cleaned without a certification). A later genuine retry may
        // restart the sweep below the target; that new round must still
        // acquire nothing while its tip stays under the objective.
        wait_update_stop(&learner, &governance_id, label).await;
        let markers_before = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must be readable");
        let target_before = learner
            .test_update_pending_target(governance_id.clone())
            .await
            .expect("pending target must stay readable");
        assert_eq!(
            target_before,
            Some(Some(target)),
            "{label}: the pending target must stay pinned at {target}, got {target_before:?}"
        );
        for _ in 0..30 {
            let count = learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .expect("stable count must be readable");
            assert_eq!(count, 0, "{label} must acquire nothing");
            let markers = learner
                .test_governance_pending_acquisitions(governance_id.clone())
                .await
                .expect("pending markers must stay readable");
            assert_eq!(
                markers, markers_before,
                "{label}: markers must be conserved without certification"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("final count must be readable");
    assert_eq!(
        final_count, expect_count,
        "{label} must acquire exactly {expect_count}, got {final_count}"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_stale_generation_done_below_target() {
    // Below target: apply under the pinned target, expect no acquisition.
    run_stale_boundary_case(Boundary::Below, 0, "below target").await;
}

#[test(tokio::test)]
async fn gov_copy_stale_generation_done_at_target() {
    // At target: reach the pinned target, expect exactly one.
    run_stale_boundary_case(Boundary::At, 1, "at target").await;
}

#[test(tokio::test)]
async fn gov_copy_stale_generation_done_above_target() {
    // Above target: genuine owner event past the target, expect exactly one.
    run_stale_boundary_case(Boundary::Above, 1, "above target").await;
}

async fn run_current_case(boundary: Boundary, expect_count: u64, label: &str) {
    // Freeze generations while the live round decides: a 30s round
    // cadence keeps the updater in its first round from setup through
    // the decision barrier, so no retry can advance the generation or
    // certify by re-read. Budgets are unchanged (3 round retries,
    // 1 witness retry); only the cadence is stretched past the test.
    let mut update_sync = fast_update_sync();
    update_sync.round_retry_interval_secs = 30;
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(update_sync),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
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
    learner.update_subject(governance_id.clone()).await.unwrap();
    let live = newest_held_request_round(&learner).await;
    let target = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    wait_pending_target(&learner, &governance_id, target, label).await;
    if matches!(boundary, Boundary::Above) {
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
            }),
            true,
        )
        .await
        .unwrap();
    }
    let last = match boundary {
        Boundary::Below => target - 1,
        Boundary::At => target,
        Boundary::Above => target + 1,
    };
    let mut ledger = Vec::new();
    for sn in 0..=last {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .expect("ledger event must be readable"),
        );
    }
    // Freeze check: no retry may have advanced the round or moved the
    // target while the Above fact landed. A re-read would prove the
    // barrier vacuous, so both must still name the live round.
    let frozen_round = newest_held_request_round(&learner).await;
    assert_eq!(
        frozen_round, live,
        "{label}: the round must stay frozen at {live}, got {frozen_round}"
    );
    let frozen_target = learner
        .test_update_pending_target(governance_id.clone())
        .await
        .expect("pending target must stay readable");
    assert_eq!(
        frozen_target,
        Some(Some(target)),
        "{label}: the pending target must stay pinned at {target}, got {frozen_target:?}"
    );
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        live,
    )
    .await;
    // The batch must be applied and its completion recorded with the
    // live generation before any verdict: a retry re-read or a stale
    // round must not satisfy this barrier.
    get_subject(&learner, governance_id.clone(), Some(last), true)
        .await
        .expect("the live batch must apply before the verdict");
    let mut last_decision = None;
    for _ in 0..100 {
        let decisions = learner
            .test_copy_decisions_with_worker(governance_id.clone(), last)
            .await
            .expect("copy decisions must be readable");
        if let Some(found) = decisions.iter().find(
            |(generation, worker, notified, _, fallback)| {
                *generation == live
                    && worker.ends_with("/user/node/distributor")
                    && *notified
                    && !fallback
            },
        ) {
            last_decision = Some(found.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (decision_generation, _, decision_notified, _, decision_fallback) =
        last_decision.expect(
            "live batch must decide with its own generation, no matching decision observed",
        );
    assert_eq!(
        decision_generation, live,
        "{label}: the decision must name the live round"
    );
    assert!(
        decision_notified,
        "{label}: the live updater must be notified"
    );
    assert!(
        !decision_fallback,
        "{label}: the live path never falls back by itself"
    );
    // The frozen generation still names the live round after the
    // decision: no retry advanced it.
    let settled_round = newest_held_request_round(&learner).await;
    assert_eq!(
        settled_round, live,
        "{label}: the round must still be {live} after the decision, got {settled_round}"
    );
    if expect_count > 0 {
        // The updater must certify itself: no worker fallback ran (the
        // decision above forbids it) and only the updater clears its
        // pending target. Poll the cleaned target before the stop so a
        // missing certification fails fast: a mutant that never
        // certifies also never stops, and waiting for the stop first
        // would burn the whole stop budget before reaching this assert.
        let mut cleared_target = None;
        for _ in 0..100 {
            cleared_target = learner
                .test_update_pending_target(governance_id.clone())
                .await
                .expect("pending target must stay readable");
            if cleared_target == Some(None) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            cleared_target,
            Some(None),
            "{label}: certifying must clean the pending target, got {cleared_target:?}"
        );
        wait_update_stop(&learner, &governance_id, label).await;
        wait_deferred_count(&learner, governance_id.clone(), expect_count)
            .await;
        let final_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("final count must be readable");
        assert_eq!(
            final_count, expect_count,
            "{label} must acquire exactly {expect_count}"
        );
        let markers_after = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must be readable");
        assert!(
            markers_after.is_empty(),
            "{label}: certifying must clear pending markers, got {markers_after:?}"
        );
        for _ in 0..30 {
            let stable_count = learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .expect("stable count must be readable");
            assert_eq!(
                stable_count, expect_count,
                "{label} must stay at exactly {expect_count} while quiescent"
            );
            let stable_alive = learner
                .test_update_alive(governance_id.clone())
                .await
                .expect("liveness must stay readable");
            assert!(!stable_alive, "{label} must stay stopped while quiescent");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    } else {
        // Below the live target: the updater must still be alive right
        // after its own Done, proving the partial completion neither
        // stopped it nor certified. The zero then holds while alive.
        let alive_after_done = learner
            .test_update_alive(governance_id.clone())
            .await
            .expect("liveness must be readable right after the decision");
        assert!(
            alive_after_done,
            "{label}: the updater must stay alive after a partial completion"
        );
        let markers_before = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must be readable");
        for _ in 0..30 {
            let count = learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .expect("stable count must be readable");
            assert_eq!(count, 0, "{label} must acquire nothing");
            let alive = learner
                .test_update_alive(governance_id.clone())
                .await
                .expect("liveness must stay readable");
            assert!(alive, "{label} must stay alive below the target");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let markers_after = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must stay readable");
        assert_eq!(
            markers_after, markers_before,
            "{label}: markers must be conserved without certification"
        );
        let pending_after = learner
            .test_update_pending_target(governance_id.clone())
            .await
            .expect("pending target must stay readable");
        assert_eq!(
            pending_after,
            Some(Some(target)),
            "{label}: the pending target must stay pinned at {target}, got {pending_after:?}"
        );
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("final count must be readable");
    assert_eq!(
        final_count, expect_count,
        "{label} must acquire exactly {expect_count}"
    );
    let requesters = learner
        .test_list_requesters(governance_id.clone())
        .await
        .expect("requesters must be readable");
    assert!(
        requesters.is_empty(),
        "{label}: no auxiliary requesters may survive, got {requesters:?}"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_current_below_target_stays_live() {
    run_current_case(Boundary::Below, 0, "current below target").await;
}

#[test(tokio::test)]
async fn gov_copy_current_at_target_acquires() {
    run_current_case(Boundary::At, 1, "current at target").await;
}

#[test(tokio::test)]
async fn gov_copy_current_above_target_acquires() {
    run_current_case(Boundary::Above, 1, "current above target").await;
}

#[test(tokio::test)]
async fn gov_copy_stale_done_propagates_local_sn_error() {
    // The stale updater read must propagate failures instead of
    // hiding them behind an empty default. Pause the worker after
    // apply and before notify, arm a one-shot node-local fault for
    // the updater lane, then release: the next stale read must be the
    // updater one, surface exactly one error, stop the updater and
    // never certify.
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
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;
    let target = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    let tip = target;
    wait_pending_target(&learner, &governance_id, target, "error setup").await;
    assert_eq!(target, tip, "the parked round must target the tip");
    let mut ledger = Vec::new();
    for sn in 0..=tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    // Park the per-subject worker after acquire before the stop
    // drains: the batch must land and park while the updater is
    // still parked at exhaustion. Applied first, then the fault is
    // armed only while the updater stale read is the next local read.
    learner.test_pause_after_acquire(true).await.unwrap();
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round - 1,
        format!("/user/node/distributor_{}", governance_id),
    )
    .await;
    for _ in 0..100 {
        if learner
            .test_after_acquire_hold_count()
            .await
            .expect("after-acquire hold must be readable")
            >= 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        learner.test_after_acquire_hold_count().await.unwrap(),
        1,
        "the batch must park before notify"
    );
    // Arm the one-shot fault while the batch is parked and the
    // updater is still parked at exhaustion: the next stale read is
    // the updater one. Release the batch first so it applies while
    // still parked, prove the tip, then release the stop.
    learner
        .test_fail_local_sn_read_for(governance_id.clone())
        .await
        .unwrap();
    learner.test_pause_after_acquire(false).await.unwrap();
    get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    // The stale completion reaches the parked round and fails its
    // local read: exactly one error, consumed by the updater lane,
    // updater stopped, no certification.
    for _ in 0..100 {
        if learner
            .test_stale_read_error_count(governance_id.clone())
            .await
            .expect("stale read errors must be readable")
            >= 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        learner
            .test_stale_read_error_count(governance_id.clone())
            .await
            .unwrap(),
        1,
        "a failed local read must surface exactly one error"
    );
    let reader = learner
        .test_stale_read_fault_reader(governance_id.clone())
        .await
        .unwrap()
        .expect("the armed fault must be consumed");
    assert!(
        reader.contains("update::Update"),
        "the updater stale branch must consume the fault, got {reader}"
    );
    wait_update_stop(&learner, &governance_id, "error stop").await;
    for _ in 0..30 {
        let quiescent_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("quiescent count must be readable");
        assert_eq!(
            quiescent_count, 0,
            "a failed local read must not certify while quiescent"
        );
        let quiescent_alive = learner
            .test_update_alive(governance_id.clone())
            .await
            .expect("liveness must stay readable");
        assert!(
            !quiescent_alive,
            "the updater must stay stopped while quiescent"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let final_error_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("final count must be readable");
    assert_eq!(
        final_error_count, 0,
        "a failed local read must never certify, got {final_error_count}"
    );
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .expect("final liveness must be readable"),
        "the updater must stay stopped at the end"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// Same race through the manual catch-up round: no `Auth` update
/// exists, so only the `gov_manual_update` path can certify the tip
/// and run the single deferred acquisition.
#[test(tokio::test)]
async fn gov_copy_distribution_done_survives_retry_exhaustion_stop_manual() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    // The learner syncs the first version through a normal round so
    // the manual catch-up below starts behind with a live governance.
    // That sync already certifies one deferred acquisition.
    learner.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&learner, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(
        learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap(),
        1,
        "the setup sync certifies exactly one acquisition"
    );
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "no auth round may certify this copy"
    );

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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner
        .test_trigger_gov_update(governance_id.clone())
        .await
        .unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;

    // The final batch starts past the locally applied tip: an
    // overlap would be dropped as a stale head instead of applying.
    let local_sn = get_subject(&learner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    let mut ledger = Vec::new();
    for sn in local_sn + 1..=tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round,
    )
    .await;
    get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();

    // The stop is the completion proof: only after the round is gone
    // may the count be read as final, never right after the release.
    for _ in 0..300 {
        if !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "no auth round lingers behind the manual one"
    );
    wait_deferred_count(&learner, governance_id.clone(), 2).await;
    assert_eq!(
        learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap(),
        2,
        "the drained completion certifies the tip exactly once more"
    );
    for _ in 0..30 {
        assert_eq!(
            learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .unwrap(),
            2,
            "the drained completion certifies exactly once"
        );
        assert!(
            !learner
                .test_update_alive(governance_id.clone())
                .await
                .unwrap(),
            "the stopped round must stay stopped while quiescent"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// A premature completion below the supervised target certifies
/// nothing: the round keeps waiting, no deferred acquisition runs,
/// and releasing the exhausted stop still runs none.
#[test(tokio::test)]
async fn gov_copy_premature_target_done_is_ignored() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D", "E"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;

    // Every ledger request stays held so the supervised round never
    // completes on its own; it must reach its retry budget parked.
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;

    // A complete-looking batch below the offered tip must not
    // certify: the round stays alive and nothing is acquired, even
    // though the generation matches and would stop the actor.
    let mut ledger = Vec::new();
    for sn in 0..tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round,
    )
    .await;
    get_subject(&learner, governance_id.clone(), Some(tip - 1), true)
        .await
        .unwrap();
    assert!(
        learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "a premature completion must not stop the supervised round"
    );
    assert_eq!(
        learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap(),
        0,
        "no acquisition runs before the supervised tip"
    );

    // Releasing the exhausted stop still acquires nothing: the only
    // queued completion stayed below the target, and no supervisor
    // remains to run anything else afterwards. Wait for the real stop
    // first, then reassert the zero while quiescent: a late
    // acquisition would otherwise escape a single immediate read.
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    for _ in 0..300 {
        if !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "the exhausted round must stop after release"
    );
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .unwrap(),
            0,
            "stopping below the target acquires nothing, even while quiescent"
        );
        assert!(
            !learner
                .test_update_alive(governance_id.clone())
                .await
                .unwrap(),
            "the stopped round must stay stopped while quiescent"
        );
    }

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// An unsupervised governance copy still runs its deferred pass
/// exactly once through the direct fallback. `UpdateType::Request`
/// rounds live under `/user/request` and are never told
/// `DistributionDone` (only the auth and manual paths are), so this
/// fallback is the only acquisition they can ever trigger.
#[test(tokio::test)]
async fn gov_copy_unsupervised_completion_runs_deferred_fallback() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;

    // No update round of any kind runs here: the injected batch must
    // complete through the unsupervised fallback alone.
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "no supervised round may certify this copy"
    );
    let mut ledger = Vec::new();
    for sn in 0..=tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        0,
    )
    .await;
    get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();

    wait_deferred_count(&learner, governance_id.clone(), 1).await;
    assert_eq!(
        learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap(),
        1,
        "the unsupervised copy acquires exactly once via fallback"
    );

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// A late answer of a dead supervised round below its target must not
/// run the unsupervised fallback: no deferred acquisition, markers
/// kept, serving still blocked. The deferred pass clears markers and
/// opens the serving gate together, so markers conserved plus an
/// unchanged trigger count proves the gate never opened.
#[test(tokio::test)]
async fn gov_copy_late_supervised_below_target_never_acquires() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    // The learner first converges to this member-only tip through a
    // normal supervised round, so the later schema window applies as
    // an update (deferred markers) instead of a fresh creation.
    let base = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    learner.update_subject(governance_id.clone()).await.unwrap();
    for _ in 0..300 {
        match get_subject(&learner, governance_id.clone(), Some(base), true)
            .await
        {
            Ok(_) => break,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    get_subject(&learner, governance_id.clone(), Some(base), true)
        .await
        .unwrap();
    for _ in 0..300 {
        if !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // A contract window so the catch-up defers artifact work: the
    // partial apply below must leave pending markers behind. The
    // learner never votes on these facts: SN2 compiles with the
    // owner alone, and SN3 grants the compiler role together with
    // the change, so its compile still uses the pre-event compilers.
    // A behind compiler would answer Unavailable and stall the emit.
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "roles": {
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [{"name": "Owner", "namespace": []}],
                        "validator": [{"name": "Owner", "namespace": []}],
                        "witness": [{"name": "Owner", "namespace": []}],
                        "creator": [
                            {"name": "Owner", "namespace": [], "quantity": 10}
                        ],
                        "issuer": [{"name": "Owner", "namespace": []}],
                    },
                }],
            },
            "schemas": {
                "add": [
                    {
                        "id": "Example",
                        "contract": EXAMPLE_CONTRACT,
                        "initial_value": {
                            "one": 0,
                            "two": 0,
                            "three": 0,
                        }
                    }
                ]
            },
        }),
        true,
    )
    .await
    .unwrap();
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "roles": {
                "governance": {
                    "add": {"compiler": ["Learner"]}
                }
            },
            "schemas": {
                "change": [{
                    "actual_id": "Example",
                    "new_contract": EXAMPLE_CONTRACT_V2
                }]
            }
        }),
        true,
    )
    .await
    .unwrap();
    // A trailing member fact moves the tip past the schema window so
    // the late batch below can name a real target above it.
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
        }),
        true,
    )
    .await
    .unwrap();
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;

    // Every ledger request stays held so the supervised round never
    // completes on its own; it must reach its retry budget parked.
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;

    // Let the parked round die uncertified: the supervisor records
    // its generation and stops.
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    for _ in 0..300 {
        if !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "the exhausted round stops without certifying below the target"
    );
    // The dead-round record travels by fire-and-forget tell: wait
    // for it with a bounded poll so the late batch provably meets
    // the gate under test instead of racing it.
    for _ in 0..300 {
        if learner
            .test_has_dead_supervised_round(governance_id.clone(), round)
            .await
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        learner
            .test_has_dead_supervised_round(governance_id.clone(), round)
            .await
            .unwrap_or(false),
        "the dead round must be recorded before the late batch arrives"
    );

    // Baseline before the late stimulus: phase one certified its
    // own tip, so the deferred trigger count may already be nonzero;
    // what matters is that the late batch adds nothing.
    let base_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .unwrap();
    // The late batch names the dead generation and claims
    // completeness, but only reaches below the offered tip. It
    // starts at the learner's tip: an older head would be discarded
    // as stale (`EnsureNextSn`) instead of exercising the fallback
    // gate under test.
    let mut ledger = Vec::new();
    for sn in (base + 1)..tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round,
    )
    .await;
    // The batch applies (the learner reaches below the tip) but
    // must not certify: the supervisor is gone and the generation
    // is recorded dead, so the unsupervised fallback stays off.
    get_subject(&learner, governance_id.clone(), Some(tip - 1), true)
        .await
        .unwrap();

    // The fallback would clear markers and bump the count
    // asynchronously: poll a bounded budget, failing fast if it
    // ever fires, so a settled read is not rushed. The late batch
    // must add nothing on top of the phase-one baseline.
    for _ in 0..30 {
        assert_eq!(
            learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .unwrap(),
            base_count,
            "a late supervised answer below its target never acquires"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .unwrap()
            .is_empty(),
        "the late batch below the target keeps its deferred markers"
    );
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "no supervisor is resurrected by the late batch"
    );

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// Waits until the Auth updater for one subject disappears, proving
/// the exhausted round stopped. Propagates read errors and asserts
/// the terminal state with the last observed value.
async fn wait_update_stopped(
    api: &Api,
    subject: &DigestIdentifier,
    label: &str,
) {
    let mut last = true;
    for _ in 0..100 {
        last = api
            .test_update_alive(subject.clone())
            .await
            .expect("update liveness must be readable");
        if !last {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{label}: updater never stopped, last alive={last}");
}

/// Waits for a processed copy decision matching the expected tuple
/// for one subject and tip, returning the full observed list.
async fn wait_copy_decision(
    api: &Api,
    subject: &DigestIdentifier,
    tip: u64,
    generation: u64,
    expect_notified: bool,
    expect_late: bool,
    expect_fallback: bool,
    label: &str,
) -> Vec<(u64, String, bool, bool, bool)> {
    let mut last = Vec::new();
    for _ in 0..100 {
        last = api
            .test_copy_decisions_with_worker(subject.clone(), tip)
            .await
            .expect("copy decisions must be readable");
        if last.iter().any(|(observed, _, notified, late, fallback)| {
            *observed == generation
                && *notified == expect_notified
                && *late == expect_late
                && *fallback == expect_fallback
        }) {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "{label}: never observed decision ({generation},{expect_notified},{expect_late},{expect_fallback}) at tip {tip}, last={last:?}"
    );
}

/// Waits for the generation, not for a particular verdict. Callers then
/// assert the exact tuple so a wrong classification fails immediately.
async fn wait_copy_decision_generation(
    api: &Api,
    subject: &DigestIdentifier,
    tip: u64,
    generation: u64,
    label: &str,
) -> Vec<(u64, String, bool, bool, bool)> {
    let mut last = Vec::new();
    for _ in 0..100 {
        last = api
            .test_copy_decisions_with_worker(subject.clone(), tip)
            .await
            .expect("copy decisions must be readable");
        if last
            .iter()
            .any(|(observed, _, _, _, _)| *observed == generation)
        {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "{label}: generation {generation} never produced a decision at tip {tip}, last={last:?}"
    );
}

/// Ordered update-ledger case: pins the supervised target and parks
/// only the exhausted stop, allowing the batch to apply and queue its
/// completion before the dead record is confirmed. The copy boundary
/// stays unblocked so the worker can process the dead-round `ask`.
async fn run_ordered_batch_first_case(
    to_per_subject: bool,
    boundary: Boundary,
    expect_count: u64,
    label: &str,
) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let worker_path = if to_per_subject {
        learner
            .test_ensure_distributor(governance_id.clone())
            .await
            .unwrap();
        format!("/user/node/distributor_{governance_id}")
    } else {
        "/user/node/distributor".to_owned()
    };
    // Park only the exhausted stop: the batch must prove apply and
    // queued completion while the record is still pending. The copy
    // boundary is not parked here because that would block the same
    // worker that must receive the dead record via ask.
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;
    let target = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    wait_pending_target(&learner, &governance_id, target, label).await;
    assert!(
        learner
            .test_update_alive(governance_id.clone())
            .await
            .expect("updater must be readable"),
        "{label}: updater must be alive before the race"
    );
    // Above pins the target before the extra event, like the stale
    // matrix does: the target stays the pre-extra tip while the batch
    // reaches past it.
    let inject_tip = match boundary {
        Boundary::Below => target.saturating_sub(1),
        Boundary::At => target,
        Boundary::Above => {
            emit_fact(
                &owner,
                governance_id.clone(),
                json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
                true,
            )
            .await
            .unwrap();
            let tip_above =
                get_subject(&owner, governance_id.clone(), None, true)
                    .await
                    .unwrap()
                    .sn;
            assert!(
                tip_above > target,
                "{label}: extra fact must advance the tip past {target}"
            );
            tip_above
        }
    };
    // Pending target must still pin the pre-extra objective.
    let pinned = learner
        .test_update_pending_target(governance_id.clone())
        .await
        .expect("pending target must be readable");
    assert_eq!(
        pinned,
        Some(Some(target)),
        "{label}: pending target must pin {target}, got {pinned:?}"
    );
    let mut ledger = Vec::new();
    for sn in 0..=inject_tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    let markers_before = seed_pending_markers(
        &owner,
        &learner,
        &governance_id,
        round - 1,
        &worker_path,
        label,
    )
    .await;
    ledger.retain(|event| event.sn > 1);
    assert!(!ledger.is_empty(), "{label}: measured suffix must be new");
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round - 1,
        worker_path.clone(),
    )
    .await;
    // Batch first: the decision must appear while the stop is still
    // parked, proving apply and queued completion before the record.
    // The record is not yet confirmed, so every generation reads as
    // unknown (late) with no direct fallback; the updater still alive
    // receives the tell. At/above certifies later via the updater
    // stale path, below stays silent.
    let early_decisions = wait_copy_decision(
        &learner,
        &governance_id,
        inject_tip,
        round - 1,
        true,
        true,
        false,
        label,
    )
    .await;
    assert!(
        early_decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == &worker_path),
        "{label}: early decision must run on {worker_path}, got {early_decisions:?}"
    );
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    wait_update_stopped(&learner, &governance_id, label).await;
    // Record confirmed and updater stopped after the completion ran.
    let mut snapshot_ok = false;
    for _ in 0..100 {
        let (_, entries, _, _) = learner
            .test_dead_round_snapshot("/user/node/distributor")
            .await
            .expect("dead snapshot must be readable");
        if entries.iter().any(|(subject, generation, target_sn)| {
            subject == &governance_id.to_string()
                && *generation == round - 1
                && *target_sn == target
        }) {
            snapshot_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        snapshot_ok,
        "{label}: dead record for generation {} target {target} must confirm",
        round - 1
    );
    let decisions = early_decisions;
    assert!(
        decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == &worker_path),
        "{label}: decision must run on {worker_path}, got {decisions:?}"
    );
    if expect_count > 0 {
        get_subject(&learner, governance_id.clone(), Some(inject_tip), true)
            .await
            .expect("applied tip must be readable");
        wait_deferred_count(&learner, governance_id.clone(), expect_count)
            .await;
        let markers_after = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must be readable");
        assert!(
            markers_after.is_empty(),
            "{label}: certifying must clear pending markers, got {markers_after:?}"
        );
    }
    // Full resource stability: count, markers, attempts and requesters
    // reasserted every round, so no Above closes after the first
    // acquisition without proving quiescence.
    for _ in 0..30 {
        let stable_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("stable count must be readable");
        assert_eq!(
            stable_count, expect_count,
            "{label} must stay at {expect_count}, got {stable_count}"
        );
        let stable_markers = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("stable markers must be readable");
        if expect_count > 0 {
            assert!(
                stable_markers.is_empty(),
                "{label}: markers must stay cleared, got {stable_markers:?}"
            );
        } else {
            assert_eq!(
                stable_markers, markers_before,
                "{label}: markers must be conserved without certification"
            );
        }
        assert_eq!(
            learner
                .test_active_attempts_len()
                .await
                .expect("stable attempts must be readable"),
            0,
            "{label}: no copy attempts may survive while quiescent"
        );
        assert!(
            learner
                .test_list_requesters(governance_id.clone())
                .await
                .expect("stable requesters must be readable")
                .is_empty(),
            "{label}: no requesters may survive while quiescent"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("final count must be readable");
    assert_eq!(
        final_count, expect_count,
        "{label} must acquire exactly {expect_count}, got {final_count}"
    );
    assert_eq!(
        learner
            .test_active_attempts_len()
            .await
            .expect("final attempts must be readable"),
        0,
        "{label}: no copy attempts may survive"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "{label}: no requesters may survive"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_global_below_stays_silent() {
    run_ordered_batch_first_case(false, Boundary::Below, 0, "global below")
        .await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_global_at_acquires_once() {
    run_ordered_batch_first_case(false, Boundary::At, 1, "global at").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_global_above_acquires_once() {
    run_ordered_batch_first_case(false, Boundary::Above, 1, "global above")
        .await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_subject_below_stays_silent() {
    run_ordered_batch_first_case(true, Boundary::Below, 0, "subject below")
        .await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_subject_at_acquires_once() {
    run_ordered_batch_first_case(true, Boundary::At, 1, "subject at").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_subject_above_acquires_once() {
    run_ordered_batch_first_case(true, Boundary::Above, 1, "subject above")
        .await;
}

/// Record-first ordering: the dead record confirms and the updater
/// stops before the late batch arrives. Without a supervisor the
/// worker alone must stay silent below and run the direct fallback
/// at target.
async fn run_record_first_case(
    to_per_subject: bool,
    inject_tip: u64,
    target: u64,
    expect_count: u64,
    label: &str,
) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let worker_path = if to_per_subject {
        learner
            .test_ensure_distributor(governance_id.clone())
            .await
            .unwrap();
        format!("/user/node/distributor_{governance_id}")
    } else {
        "/user/node/distributor".to_owned()
    };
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;
    let live_target = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert_eq!(
        live_target, target,
        "{label}: live target must be {target}, got {live_target}"
    );
    wait_pending_target(&learner, &governance_id, target, label).await;
    // Record first: release the stop, wait for the stop and the
    // confirmed record before the batch arrives.
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    wait_update_stopped(&learner, &governance_id, label).await;
    let mut snapshot_ok = false;
    for _ in 0..100 {
        let (_, entries, _, _) = learner
            .test_dead_round_snapshot("/user/node/distributor")
            .await
            .expect("record-first snapshot must be readable");
        if entries.iter().any(|(subject, generation, target_sn)| {
            subject == &governance_id.to_string()
                && *generation == round - 1
                && *target_sn == target
        }) {
            snapshot_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        snapshot_ok,
        "{label}: dead record must confirm before the batch"
    );
    let mut ledger = Vec::new();
    for sn in 0..=inject_tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    let markers_before = seed_pending_markers(
        &owner,
        &learner,
        &governance_id,
        round - 1,
        &worker_path,
        label,
    )
    .await;
    ledger.retain(|event| event.sn > 1);
    assert!(!ledger.is_empty(), "{label}: measured suffix must be new");
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round - 1,
        worker_path.clone(),
    )
    .await;
    // Without a supervisor the worker runs the direct fallback at or
    // above target and stays silent below.
    let expect_late = expect_count == 0;
    let expect_fallback = expect_count == 1;
    let decisions = wait_copy_decision(
        &learner,
        &governance_id,
        inject_tip,
        round - 1,
        false,
        expect_late,
        expect_fallback,
        label,
    )
    .await;
    assert!(
        decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == &worker_path),
        "{label}: decision must run on {worker_path}, got {decisions:?}"
    );
    if expect_count > 0 {
        get_subject(&learner, governance_id.clone(), Some(inject_tip), true)
            .await
            .expect("applied tip must be readable");
        wait_deferred_count(&learner, governance_id.clone(), expect_count)
            .await;
        let markers_after = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must be readable");
        assert!(
            markers_after.is_empty(),
            "{label}: certifying must clear pending markers, got {markers_after:?}"
        );
    }
    // Full resource stability: count, markers, attempts and requesters
    // reasserted every round, so no Above closes after the first
    // acquisition without proving quiescence.
    for _ in 0..30 {
        let stable_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("record-first stable count must be readable");
        assert_eq!(
            stable_count, expect_count,
            "{label} must stay at {expect_count}, got {stable_count}"
        );
        let stable_markers = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("stable markers must be readable");
        if expect_count > 0 {
            assert!(
                stable_markers.is_empty(),
                "{label}: markers must stay cleared, got {stable_markers:?}"
            );
        } else {
            assert_eq!(
                stable_markers, markers_before,
                "{label}: markers must be conserved without certification"
            );
        }
        assert_eq!(
            learner
                .test_active_attempts_len()
                .await
                .expect("stable attempts must be readable"),
            0,
            "{label}: no copy attempts may survive while quiescent"
        );
        assert!(
            learner
                .test_list_requesters(governance_id.clone())
                .await
                .expect("stable requesters must be readable")
                .is_empty(),
            "{label}: no requesters may survive while quiescent"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("record-first final count must be readable");
    assert_eq!(
        final_count, expect_count,
        "{label} must acquire exactly {expect_count}, got {final_count}"
    );
    assert_eq!(
        learner
            .test_active_attempts_len()
            .await
            .expect("final attempts must be readable"),
        0,
        "{label}: no copy attempts may survive"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "{label}: no requesters may survive"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_record_first_global_below_silent() {
    // Target 5 from the shared fixture; below injects 4.
    run_record_first_case(false, 4, 5, 0, "record-first global below").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_record_first_global_at_fallback() {
    run_record_first_case(false, 5, 5, 1, "record-first global at").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_record_first_subject_below_silent() {
    run_record_first_case(true, 4, 5, 0, "record-first subject below").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_record_first_subject_at_fallback() {
    run_record_first_case(true, 5, 5, 1, "record-first subject at").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_record_first_global_above_fallback() {
    // Target 5 from the shared fixture; above injects 6 with one
    // extra member fact. The record pins 5 before the extra.
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;
    let target = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert_eq!(target, 5, "shared fixture must pin target 5, got {target}");
    wait_pending_target(
        &learner,
        &governance_id,
        target,
        "record-first global above",
    )
    .await;
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    wait_update_stopped(&learner, &governance_id, "record-first global above")
        .await;
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
        true,
    )
    .await
    .unwrap();
    let tip_above = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(tip_above > target, "extra must advance past {target}");
    let mut ledger = Vec::new();
    for sn in 0..=tip_above {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    let markers_before = seed_pending_markers(
        &owner,
        &learner,
        &governance_id,
        round - 1,
        "/user/node/distributor",
        "record-first global above",
    )
    .await;
    ledger.retain(|event| event.sn > 1);
    assert!(!ledger.is_empty(), "above suffix must be new");
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round - 1,
    )
    .await;
    let decisions = wait_copy_decision(
        &learner,
        &governance_id,
        tip_above,
        round - 1,
        false,
        false,
        true,
        "record-first global above",
    )
    .await;
    assert!(
        decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker.ends_with("/distributor")),
        "above must run on the global worker, got {decisions:?}"
    );
    get_subject(&learner, governance_id.clone(), Some(tip_above), true)
        .await
        .expect("applied tip must be readable");
    wait_deferred_count(&learner, governance_id.clone(), 1).await;
    let markers_after = learner
        .test_governance_pending_acquisitions(governance_id.clone())
        .await
        .expect("pending markers must be readable");
    assert!(
        markers_after.is_empty(),
        "record-first global above: certifying must clear pending markers, got {markers_after:?}"
    );
    assert!(
        !markers_before.is_empty(),
        "record-first global above: the cleared baseline must be non-empty"
    );
    // No close after the first acquisition without proving quiescence:
    // count, markers, attempts and requesters for 30 rounds.
    for _ in 0..30 {
        let stable_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("above stable count must be readable");
        assert_eq!(
            stable_count, 1,
            "above must stay at one, got {stable_count}"
        );
        let stable_markers = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("stable markers must be readable");
        assert!(
            stable_markers.is_empty(),
            "above markers must stay cleared, got {stable_markers:?}"
        );
        assert_eq!(
            learner
                .test_active_attempts_len()
                .await
                .expect("stable attempts must be readable"),
            0,
            "above: no copy attempts may survive while quiescent"
        );
        assert!(
            learner
                .test_list_requesters(governance_id.clone())
                .await
                .expect("stable requesters must be readable")
                .is_empty(),
            "above: no requesters may survive while quiescent"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("above final count must be readable");
    assert_eq!(final_count, 1, "above must acquire once, got {final_count}");
    assert_eq!(
        learner
            .test_active_attempts_len()
            .await
            .expect("final attempts must be readable"),
        0,
        "above: no copy attempts may survive"
    );
    let final_markers = learner
        .test_governance_pending_acquisitions(governance_id.clone())
        .await
        .expect("final markers must be readable");
    assert!(
        final_markers.is_empty(),
        "above: markers must remain cleared after stability"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("final requesters must be readable")
            .is_empty(),
        "above: no requesters may survive after stability"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_record_first_subject_above_fallback() {
    // Above on the subject path with a fresh setup: target 5, inject 6.
    run_record_first_above_subject().await;
}

/// Fresh-setup subject above for record-first: target 5, inject 6.
async fn run_record_first_above_subject() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    learner
        .test_ensure_distributor(governance_id.clone())
        .await
        .unwrap();
    let worker_path = format!("/user/node/distributor_{governance_id}");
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;
    let target = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    wait_pending_target(
        &learner,
        &governance_id,
        target,
        "record-first subject above",
    )
    .await;
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    wait_update_stopped(&learner, &governance_id, "record-first subject above")
        .await;
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
        true,
    )
    .await
    .unwrap();
    let tip_above = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(
        tip_above > target,
        "record-first subject above: extra must advance past {target}"
    );
    let mut ledger = Vec::new();
    for sn in 0..=tip_above {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    let markers_before = seed_pending_markers(
        &owner,
        &learner,
        &governance_id,
        round - 1,
        &worker_path,
        "record-first subject above",
    )
    .await;
    ledger.retain(|event| event.sn > 1);
    assert!(!ledger.is_empty(), "above suffix must be new");
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round - 1,
        worker_path.clone(),
    )
    .await;
    let decisions = wait_copy_decision(
        &learner,
        &governance_id,
        tip_above,
        round - 1,
        false,
        false,
        true,
        "record-first subject above",
    )
    .await;
    assert!(
        decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == &worker_path),
        "above must run on {worker_path}, got {decisions:?}"
    );
    get_subject(&learner, governance_id.clone(), Some(tip_above), true)
        .await
        .expect("applied tip must be readable");
    wait_deferred_count(&learner, governance_id.clone(), 1).await;
    let markers_after = learner
        .test_governance_pending_acquisitions(governance_id.clone())
        .await
        .expect("pending markers must be readable");
    assert!(
        markers_after.is_empty(),
        "record-first subject above: certifying must clear pending markers, got {markers_after:?}"
    );
    assert!(
        !markers_before.is_empty(),
        "record-first subject above: the cleared baseline must be non-empty"
    );
    // No close after the first acquisition without proving quiescence:
    // count, markers, attempts and requesters for 30 rounds.
    for _ in 0..30 {
        let stable_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("above stable count must be readable");
        assert_eq!(
            stable_count, 1,
            "above must stay at one, got {stable_count}"
        );
        let stable_markers = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("stable markers must be readable");
        assert!(
            stable_markers.is_empty(),
            "above markers must stay cleared, got {stable_markers:?}"
        );
        assert_eq!(
            learner
                .test_active_attempts_len()
                .await
                .expect("stable attempts must be readable"),
            0,
            "above: no copy attempts may survive while quiescent"
        );
        assert!(
            learner
                .test_list_requesters(governance_id.clone())
                .await
                .expect("stable requesters must be readable")
                .is_empty(),
            "above: no requesters may survive while quiescent"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        learner
            .test_active_attempts_len()
            .await
            .expect("final attempts must be readable"),
        0,
        "above: no copy attempts may survive"
    );
    let final_markers = learner
        .test_governance_pending_acquisitions(governance_id.clone())
        .await
        .expect("final markers must be readable");
    assert!(
        final_markers.is_empty(),
        "above: markers must remain cleared after stability"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("final requesters must be readable")
            .is_empty(),
        "above: no requesters may survive after stability"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// Create-only case: only genesis with is_all reaches the
/// create-only branch. Target 1 stays below (no fallback), target 0
/// certifies at genesis. Proves the guard without a supervisor and
/// that no pending events survive the Create.
async fn run_create_only_case(
    to_per_subject: bool,
    record_target: u64,
    expect_count: u64,
    label: &str,
) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    // One member fact so genesis exists; the learner stays empty so
    // the injected genesis exercises the create-only branch.
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    let worker_path = if to_per_subject {
        learner
            .test_ensure_distributor(governance_id.clone())
            .await
            .unwrap();
        format!("/user/node/distributor_{governance_id}")
    } else {
        "/user/node/distributor".to_owned()
    };
    // Record the dead round directly: no updater runs, the worker
    // alone decides. Target 1 with tip 0 is below, target 0 is at.
    // Record on the same worker that will run the batch; the global
    // helper alone would leave a per-subject worker unknown.
    if to_per_subject {
        learner
            .test_note_dead_supervised_round_on(
                &worker_path,
                governance_id.clone(),
                7,
                record_target,
            )
            .await
            .unwrap();
    } else {
        learner
            .test_note_dead_supervised_round(
                governance_id.clone(),
                7,
                record_target,
            )
            .await
            .unwrap();
    }
    let genesis = owner
        .test_get_ledger_event(governance_id.clone(), 0)
        .await
        .unwrap();
    assert_eq!(genesis.sn, 0, "{label}: genesis must be SN0");
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        vec![genesis],
        true,
        7,
        worker_path.clone(),
    )
    .await;
    let expect_late = expect_count == 0;
    let expect_fallback = expect_count == 1;
    let decisions = wait_copy_decision(
        &learner,
        &governance_id,
        0,
        7,
        false,
        expect_late,
        expect_fallback,
        label,
    )
    .await;
    assert!(
        decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == &worker_path),
        "{label}: create-only must run on {worker_path}, got {decisions:?}"
    );
    if expect_count > 0 {
        get_subject(&learner, governance_id.clone(), Some(0), true)
            .await
            .expect("applied genesis must be readable");
        wait_deferred_count(&learner, governance_id.clone(), 1).await;
    }
    // Full resource stability for the create-only branch as well:
    // count, attempts and requesters reasserted every round. Markers
    // stay out of this cell: no updater ever ran here, so there is no
    // supervised marker lifecycle to conserve or clean.
    for _ in 0..30 {
        let stable_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("create-only stable count must be readable");
        assert_eq!(
            stable_count, expect_count,
            "{label} must stay at {expect_count}, got {stable_count}"
        );
        assert_eq!(
            learner
                .test_active_attempts_len()
                .await
                .expect("stable attempts must be readable"),
            0,
            "{label}: no copy attempts may survive while quiescent"
        );
        assert!(
            learner
                .test_list_requesters(governance_id.clone())
                .await
                .expect("stable requesters must be readable")
                .is_empty(),
            "{label}: no requesters may survive while quiescent"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("create-only final count must be readable");
    assert_eq!(
        final_count, expect_count,
        "{label} must acquire exactly {expect_count}, got {final_count}"
    );
    assert_eq!(
        learner
            .test_active_attempts_len()
            .await
            .expect("final attempts must be readable"),
        0,
        "{label}: no copy attempts may survive create-only"
    );
    // No pending events may survive the Create: the worker must have
    // consumed the genesis-only batch.
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "{label}: no requesters may survive create-only"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_create_only_global_below_silent() {
    run_create_only_case(false, 1, 0, "create-only global below").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_create_only_global_at_fallback() {
    run_create_only_case(false, 0, 1, "create-only global at").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_create_only_subject_below_silent() {
    run_create_only_case(true, 1, 0, "create-only subject below").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_create_only_subject_at_fallback() {
    run_create_only_case(true, 0, 1, "create-only subject at").await;
}

/// Old generation within the window: three recorded generations, the
/// oldest still retained. Below stays silent, at and above acquire
/// via the worker without a supervisor.
async fn run_old_generation_case(
    inject_tip: u64,
    expect_count: u64,
    label: &str,
) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    // Three generations retained: the oldest (21) is still inside the
    // eight-entry window and must behave like the newest.
    for generation in [21u64, 22, 23] {
        learner
            .test_note_dead_supervised_round(
                governance_id.clone(),
                generation,
                tip,
            )
            .await
            .unwrap();
    }
    let (_, entries, _, _) = learner
        .test_dead_round_snapshot("/user/node/distributor")
        .await
        .expect("old-generation snapshot must be readable");
    for generation in [21u64, 22, 23] {
        assert!(
            entries.iter().any(|(subject, observed, target)| {
                subject == &governance_id.to_string()
                    && *observed == generation
                    && *target == tip
            }),
            "{label}: generation {generation} must be retained, got {entries:?}"
        );
    }
    let mut ledger = Vec::new();
    for sn in 0..=inject_tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        21,
    )
    .await;
    let expect_late = expect_count == 0;
    let expect_fallback = expect_count == 1;
    let decisions = wait_copy_decision(
        &learner,
        &governance_id,
        inject_tip,
        21,
        false,
        expect_late,
        expect_fallback,
        label,
    )
    .await;
    assert!(
        decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker.ends_with("/distributor")),
        "{label}: oldest must run on the global worker, got {decisions:?}"
    );
    if expect_count > 0 {
        get_subject(&learner, governance_id.clone(), Some(inject_tip), true)
            .await
            .unwrap();
        wait_deferred_count(&learner, governance_id.clone(), 1).await;
    }
    let mut last_count: u64;
    for _ in 0..30 {
        last_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("old-generation stable count must be readable");
        assert_eq!(
            last_count, expect_count,
            "{label} must stay at {expect_count}, got {last_count}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("old-generation final count must be readable");
    assert_eq!(
        final_count, expect_count,
        "{label} oldest must acquire exactly {expect_count}, got {final_count}"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_old_generation_below_silent() {
    // Tip 5; below injects 4 with the oldest retained generation.
    run_old_generation_case(4, 0, "old generation below").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_old_generation_at_acquires() {
    run_old_generation_case(5, 1, "old generation at").await;
}

/// Oldest retained generation from a genuine Auth exhaustion.
/// Record-first: the stop is released and the dead record confirmed on
/// both workers before the batch arrives, so the worker fallback path
/// classifies the oldest generation on its own. No test-only record
/// helper is used: every generation in the snapshot was recorded by
/// the real retry-budget exhaustion.
async fn run_real_oldest_case(
    to_per_subject: bool,
    boundary: Boundary,
    expect_count: u64,
    label: &str,
) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    for name in ["Learner", "A", "B", "C", "D"] {
        let key = if name == "Learner" {
            learner.public_key().to_owned()
        } else {
            KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
                .public_key()
                .to_string()
        };
        let mut member =
            json!({"members": {"add": [{"name": name, "key": key}]}});
        if name == "Learner" {
            member["roles"] =
                json!({"governance": {"add": {"witness": [name]}}});
        }
        emit_fact(&owner, governance_id.clone(), member, true)
            .await
            .unwrap();
    }
    let worker_path = if to_per_subject {
        learner
            .test_ensure_distributor(governance_id.clone())
            .await
            .unwrap();
        format!("/user/node/distributor_{governance_id}")
    } else {
        "/user/node/distributor".to_owned()
    };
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;
    let target = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    wait_pending_target(&learner, &governance_id, target, label).await;
    assert!(
        learner
            .test_update_alive(governance_id.clone())
            .await
            .expect("updater must be readable"),
        "{label}: updater must be alive before the race"
    );
    let inject_tip = match boundary {
        Boundary::Below => target.saturating_sub(1),
        Boundary::At => target,
        Boundary::Above => {
            emit_fact(
                &owner,
                governance_id.clone(),
                json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
                true,
            )
            .await
            .unwrap();
            let tip_above =
                get_subject(&owner, governance_id.clone(), None, true)
                    .await
                    .unwrap()
                    .sn;
            assert!(
                tip_above > target,
                "{label}: extra fact must advance the tip past {target}"
            );
            tip_above
        }
    };
    // Record first: release the stop and wait for the confirmed record
    // on the target worker before the batch arrives.
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    wait_update_stopped(&learner, &governance_id, label).await;
    let first = round.saturating_sub(7).max(1);
    assert!(
        first < round,
        "{label}: exhaustion must record more than the last generation, got round {round}"
    );
    let mut snapshot_ok = false;
    let mut oldest_seen = u64::MAX;
    for _ in 0..100 {
        let (_, entries, _, _) = learner
            .test_dead_round_snapshot(&worker_path)
            .await
            .expect("real oldest snapshot must be readable");
        let mut generations: Vec<u64> = entries
            .iter()
            .filter(|(subject, _, entry_target)| {
                subject == &governance_id.to_string() && *entry_target == target
            })
            .map(|(_, generation, _)| *generation)
            .collect();
        generations.sort_unstable();
        if !generations.is_empty() {
            oldest_seen = generations[0];
        }
        let expected: Vec<u64> = (first..=round).collect();
        if generations == expected {
            snapshot_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        snapshot_ok,
        "{label}: worker {worker_path} must record generations {first}..={round} with target {target}, oldest seen {oldest_seen}"
    );
    let oldest = first;
    if matches!(boundary, Boundary::At) {
        release_real_old_response(&learner, &governance_id, inject_tip, oldest)
            .await;
    } else {
        let mut ledger = Vec::new();
        for sn in 0..=inject_tip {
            ledger.push(
                owner
                    .test_get_ledger_event(governance_id.clone(), sn)
                    .await
                    .expect("ledger event must be readable"),
            );
        }
        inject_gov_batch_to(
            &learner,
            &owner_key,
            governance_id.clone(),
            ledger,
            true,
            oldest,
            worker_path.clone(),
        )
        .await;
    }
    // Without a supervisor the worker runs the direct fallback at or
    // above the recorded target and stays silent below it.
    let expect_late = expect_count == 0;
    let expect_fallback = expect_count == 1;
    let decisions = if matches!(boundary, Boundary::At) {
        let decisions = wait_copy_decision_generation(
            &learner,
            &governance_id,
            inject_tip,
            oldest,
            label,
        )
        .await;
        assert!(
            decisions
                .iter()
                .any(|(observed, _, notified, late, fallback)| {
                    *observed == oldest
                        && *notified == false
                        && *late == expect_late
                        && *fallback == expect_fallback
                }),
            "{label}: real response generation {oldest} misclassified, got {decisions:?}"
        );
        decisions
    } else {
        wait_copy_decision(
            &learner,
            &governance_id,
            inject_tip,
            oldest,
            false,
            expect_late,
            expect_fallback,
            label,
        )
        .await
    };
    assert!(
        decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == &worker_path),
        "{label}: oldest decision must run on {worker_path}, got {decisions:?}"
    );
    get_subject(&learner, governance_id.clone(), Some(inject_tip), true)
        .await
        .expect("applied tip must be readable");
    if expect_count > 0 {
        wait_deferred_count(&learner, governance_id.clone(), expect_count)
            .await;
        let markers_after = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must be readable");
        assert!(
            markers_after.is_empty(),
            "{label}: fallback acquisition must clear pending markers, got {markers_after:?}"
        );
    } else {
        let markers_before = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must be readable");
        let markers_after = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must stay readable");
        assert_eq!(
            markers_after, markers_before,
            "{label}: markers must be conserved without fallback"
        );
    }
    for _ in 0..30 {
        let stable_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("stable count must be readable");
        assert_eq!(
            stable_count, expect_count,
            "{label} must stay at {expect_count}, got {stable_count}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("final count must be readable");
    assert_eq!(
        final_count, expect_count,
        "{label} must acquire exactly {expect_count}, got {final_count}"
    );
    assert_eq!(
        learner
            .test_active_attempts_len()
            .await
            .expect("active attempts must be readable"),
        0,
        "{label}: no copy attempts may survive"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "{label}: no requesters may survive"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_real_oldest_global_below_silent() {
    run_real_oldest_case(false, Boundary::Below, 0, "real oldest global below")
        .await;
}

#[test(tokio::test)]
async fn gov_copy_real_oldest_global_at_acquires() {
    run_real_oldest_case(false, Boundary::At, 1, "real oldest global at").await;
}

#[test(tokio::test)]
async fn gov_copy_real_oldest_global_above_acquires() {
    run_real_oldest_case(false, Boundary::Above, 1, "real oldest global above")
        .await;
}

#[test(tokio::test)]
async fn gov_copy_real_oldest_subject_below_silent() {
    run_real_oldest_case(true, Boundary::Below, 0, "real oldest subject below")
        .await;
}

#[test(tokio::test)]
async fn gov_copy_real_oldest_subject_at_acquires() {
    run_real_oldest_case(true, Boundary::At, 1, "real oldest subject at").await;
}

#[test(tokio::test)]
async fn gov_copy_real_oldest_subject_above_acquires() {
    run_real_oldest_case(true, Boundary::Above, 1, "real oldest subject above")
        .await;
}

/// Eight-generation window from a genuine Auth exhaustion: bumping the
/// round budget pushes the first recorded generation forward, so the
/// test proves the evicted generation stays fail-closed while the
/// newest retained one still falls back. Same 1s cadence, only the
/// round budget grows to reach the window.
async fn run_real_evicted_case(
    boundary: Boundary,
    expect_count: u64,
    label: &str,
    retained_control: bool,
) {
    let mut update_sync = fast_update_sync();
    update_sync.max_round_retries = 8;
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(update_sync),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;
    let target = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    wait_pending_target(&learner, &governance_id, target, label).await;
    let inject_tip = match boundary {
        Boundary::Below => target.saturating_sub(1),
        Boundary::At => target,
        Boundary::Above => {
            emit_fact(
                &owner,
                governance_id.clone(),
                json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
                true,
            )
            .await
            .unwrap();
            let tip_above =
                get_subject(&owner, governance_id.clone(), None, true)
                    .await
                    .unwrap()
                    .sn;
            assert!(
                tip_above > target,
                "{label}: extra fact must advance the tip past {target}"
            );
            tip_above
        }
    };
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    wait_update_stopped(&learner, &governance_id, label).await;
    // The window keeps the last eight generations: the oldest round
    // must have been pushed out by the real exhaustion.
    let first = round.saturating_sub(7).max(1);
    assert!(
        first > 1,
        "{label}: window must evict generation 1, got round {round}"
    );
    let evicted = first - 1;
    let mut window_ok = false;
    for _ in 0..100 {
        let (_, entries, _, _) = learner
            .test_dead_round_snapshot("/user/node/distributor")
            .await
            .expect("evicted window snapshot must be readable");
        let mut generations: Vec<u64> = entries
            .iter()
            .filter(|(subject, _, entry_target)| {
                subject == &governance_id.to_string() && *entry_target == target
            })
            .map(|(_, generation, _)| *generation)
            .collect();
        generations.sort_unstable();
        let expected: Vec<u64> = (first..=round).collect();
        if generations == expected && generations.len() == 8 {
            window_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        window_ok,
        "{label}: worker must hold exactly generations {first}..={round} with target {target}"
    );
    let injected_preview = if retained_control { round } else { evicted };
    if matches!(boundary, Boundary::At) {
        assert!(
            !retained_control,
            "{label}: the real-response At case covers the evicted generation"
        );
        release_real_old_response(
            &learner,
            &governance_id,
            inject_tip,
            injected_preview,
        )
        .await;
    } else {
        let mut ledger = Vec::new();
        for sn in 0..=inject_tip {
            ledger.push(
                owner
                    .test_get_ledger_event(governance_id.clone(), sn)
                    .await
                    .expect("ledger event must be readable"),
            );
        }
        inject_gov_batch(
            &learner,
            &owner_key,
            governance_id.clone(),
            ledger,
            true,
            injected_preview,
        )
        .await;
    }
    // The retained newest generation still falls back above the
    // target; the evicted one means unknown: late at any tip, never a
    // fallback, even above the recorded target.
    let injected = injected_preview;
    let expect_late = !retained_control;
    let expect_fallback = retained_control;
    let decisions = if matches!(boundary, Boundary::At) {
        let decisions = wait_copy_decision_generation(
            &learner,
            &governance_id,
            inject_tip,
            injected,
            label,
        )
        .await;
        assert!(
            decisions
                .iter()
                .any(|(observed, _, notified, late, fallback)| {
                    *observed == injected
                        && *notified == false
                        && *late == expect_late
                        && *fallback == expect_fallback
                }),
            "{label}: evicted response generation {injected} misclassified, got {decisions:?}"
        );
        decisions
    } else {
        wait_copy_decision(
            &learner,
            &governance_id,
            inject_tip,
            injected,
            false,
            expect_late,
            expect_fallback,
            label,
        )
        .await
    };
    assert!(
        decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == "/user/node/distributor"),
        "{label}: decision must run on the global worker, got {decisions:?}"
    );
    get_subject(&learner, governance_id.clone(), Some(inject_tip), true)
        .await
        .expect("applied tip must be readable");
    if retained_control {
        wait_deferred_count(&learner, governance_id.clone(), expect_count)
            .await;
        let markers_after = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must be readable");
        assert!(
            markers_after.is_empty(),
            "{label}: fallback acquisition must clear pending markers, got {markers_after:?}"
        );
    } else {
        let markers_before = learner
            .test_governance_pending_acquisitions(governance_id.clone())
            .await
            .expect("pending markers must be readable");
        for _ in 0..30 {
            let stable_count = learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .expect("stable count must be readable");
            assert_eq!(
                stable_count, expect_count,
                "{label} must stay at {expect_count}, got {stable_count}"
            );
            let markers = learner
                .test_governance_pending_acquisitions(governance_id.clone())
                .await
                .expect("pending markers must stay readable");
            assert_eq!(
                markers, markers_before,
                "{label}: markers must be conserved without fallback"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    if retained_control {
        for _ in 0..30 {
            let stable_count = learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .expect("stable count must be readable");
            assert_eq!(
                stable_count, expect_count,
                "{label} must stay at {expect_count}, got {stable_count}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("final count must be readable");
    assert_eq!(
        final_count, expect_count,
        "{label} must acquire exactly {expect_count}, got {final_count}"
    );
    assert_eq!(
        learner
            .test_active_attempts_len()
            .await
            .expect("active attempts must be readable"),
        0,
        "{label}: no copy attempts may survive"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "{label}: no requesters may survive"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_real_evicted_below_silent() {
    run_real_evicted_case(Boundary::Below, 0, "real evicted below", false)
        .await;
}

#[test(tokio::test)]
async fn gov_copy_real_evicted_at_silent() {
    run_real_evicted_case(Boundary::At, 0, "real evicted at", false).await;
}

#[test(tokio::test)]
async fn gov_copy_real_evicted_above_silent() {
    run_real_evicted_case(Boundary::Above, 0, "real evicted above", false)
        .await;
}

#[test(tokio::test)]
async fn gov_copy_real_window_newest_above_acquires() {
    // Same eight-generation window: the newest retained generation
    // keeps the direct fallback above the target.
    run_real_evicted_case(Boundary::Above, 1, "real window newest above", true)
        .await;
}

/// Reincarnation: two incarnations reuse generation 1 with growing
/// targets. An old batch reaching the first target must not acquire
/// nor stop the second round; the authentic second target acquires.
#[test(tokio::test)]
async fn gov_copy_dead_round_reincarnation_keeps_target_isolation() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip1 = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    // Use the per-subject worker for reincarnation so record and batch
    // share the same memory: the global helper alone would leave the
    // subject worker unknown and mask the target isolation.
    let worker_path = format!("/user/node/distributor_{governance_id}");
    learner
        .test_ensure_distributor(governance_id.clone())
        .await
        .unwrap();
    // First incarnation: generation 1 with target tip1.
    learner
        .test_note_dead_supervised_round_on(
            &worker_path,
            governance_id.clone(),
            1,
            tip1,
        )
        .await
        .unwrap();
    // Second incarnation reuses generation 1 with a larger target.
    // The production Run clears the old record; simulate the clear
    // by noting the new target, which overwrites generation 1.
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
        true,
    )
    .await
    .unwrap();
    let tip2 = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(tip2 > tip1, "second incarnation must advance the tip");
    learner
        .test_note_dead_supervised_round_on(
            &worker_path,
            governance_id.clone(),
            1,
            tip2,
        )
        .await
        .unwrap();
    let (_, entries, _, _) = learner
        .test_dead_round_snapshot(&worker_path)
        .await
        .expect("reincarnation snapshot must be readable");
    let targets: Vec<u64> = entries
        .iter()
        .filter(|(subject, observed, _)| {
            subject == &governance_id.to_string() && *observed == 1
        })
        .map(|(_, _, target)| *target)
        .collect();
    assert_eq!(
        targets,
        vec![tip2],
        "reused generation must pin only the newest target, got {targets:?}"
    );
    // Old batch reaching the first target must not acquire against
    // the second target.
    let mut ledger_old = Vec::new();
    for sn in 0..=tip1 {
        ledger_old.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger_old.clone(),
        true,
        1,
        worker_path.clone(),
    )
    .await;
    let mut old_decisions = Vec::new();
    for _ in 0..100 {
        old_decisions = learner
            .test_copy_decisions_with_worker(governance_id.clone(), tip1)
            .await
            .expect("old incarnation decisions must be readable");
        if old_decisions
            .iter()
            .any(|(generation, _, _, late, fallback)| {
                *generation == 1 && *late && !fallback
            })
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        old_decisions
            .iter()
            .any(|(generation, _, _, late, fallback)| {
                *generation == 1 && *late && !fallback
            }),
        "old target must stay fail-closed against the new target, got {old_decisions:?}"
    );
    let mut last_count: u64;
    for _ in 0..30 {
        last_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("reincarnation stable count must be readable");
        assert_eq!(
            last_count, 0,
            "old batch must not acquire, got {last_count}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Authentic second target acquires exactly once.
    let mut ledger_new = Vec::new();
    for sn in 0..=tip2 {
        ledger_new.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger_new,
        true,
        1,
        worker_path.clone(),
    )
    .await;
    let new_decisions = wait_copy_decision(
        &learner,
        &governance_id,
        tip2,
        1,
        false,
        false,
        true,
        "reincarnation new target",
    )
    .await;
    assert!(
        new_decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == &worker_path),
        "new target must run on {worker_path}, got {new_decisions:?}"
    );
    get_subject(&learner, governance_id.clone(), Some(tip2), true)
        .await
        .unwrap();
    wait_deferred_count(&learner, governance_id.clone(), 1).await;
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("reincarnation final count must be readable");
    assert_eq!(
        final_count, 1,
        "new target must acquire once, got {final_count}"
    );
    // Second stop: re-note the same generation and target, the snapshot
    // must still hold a single generation 1 with target tip2, and the
    // old tip1 batch must stay silent again with the count stable at 1.
    learner
        .test_note_dead_supervised_round_on(
            &worker_path,
            governance_id.clone(),
            1,
            tip2,
        )
        .await
        .unwrap();
    let (_, entries_after, order_after, total_after) = learner
        .test_dead_round_snapshot(&worker_path)
        .await
        .expect("second-stop snapshot must be readable");
    assert_eq!(
        total_after, 1,
        "second stop must keep a single subject, got {total_after}"
    );
    assert_eq!(
        entries_after.len(),
        1,
        "second stop must keep a single generation, got {entries_after:?}"
    );
    assert!(
        entries_after.iter().any(|(subject, generation, target)| {
            subject == &governance_id.to_string()
                && *generation == 1
                && *target == tip2
        }),
        "second stop must pin generation 1 to {tip2}, got {entries_after:?}"
    );
    assert_eq!(
        order_after,
        vec![governance_id.to_string()],
        "order must hold the real subject"
    );
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger_old.clone(),
        true,
        1,
        worker_path.clone(),
    )
    .await;
    // The repeat may be a duplicate apply with no new decision; the
    // load-bearing proof is that no acquisition is added and the
    // worker still reports the old round fail-closed.
    let mut repeat_decisions = Vec::new();
    for _ in 0..30 {
        repeat_decisions = learner
            .test_copy_decisions_with_worker(governance_id.clone(), tip1)
            .await
            .expect("repeat decisions must be readable");
        if repeat_decisions.iter().any(
            |(generation, worker, _, late, fallback)| {
                *generation == 1 && worker == &worker_path && *late && !fallback
            },
        ) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        repeat_decisions.iter().any(
            |(generation, worker, _, late, fallback)| {
                *generation == 1 && worker == &worker_path && *late && !fallback
            }
        ),
        "old target must stay fail-closed after the second stop, got {repeat_decisions:?}"
    );
    let mut stable: u64;
    for _ in 0..30 {
        stable = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("second-stop stable count must be readable");
        assert_eq!(stable, 1, "count must stay at one, got {stable}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// Reincarnation with two genuine incarnations, alive window: after the
/// first real exhaustion and stop, a second `update_subject` opens a new
/// incarnation reusing generation 1 with a larger target. The production
/// Run clears the dead records, so an old batch reaching the first
/// target while the second round is alive finds no record: late and
/// without fallback, updater alive, zero acquisitions.
async fn run_reincarnation_alive_case(to_per_subject: bool, label: &str) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let worker_path = if to_per_subject {
        learner
            .test_ensure_distributor(governance_id.clone())
            .await
            .unwrap();
        format!("/user/node/distributor_{governance_id}")
    } else {
        "/user/node/distributor".to_owned()
    };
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    // First incarnation: genuine exhaustion with target tip1.
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let tip1 = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    wait_pending_target(&learner, &governance_id, tip1, label).await;
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    wait_update_stopped(&learner, &governance_id, label).await;
    let clear_paths: Vec<String> = if to_per_subject {
        vec![
            "/user/node/distributor".to_owned(),
            format!("/user/node/distributor_{governance_id}"),
        ]
    } else {
        vec!["/user/node/distributor".to_owned()]
    };
    // Clear must start from real retained state, never from an already
    // empty snapshot. Each existing worker must expose the first stop.
    for path in &clear_paths {
        let mut before_clear = Vec::new();
        for _ in 0..100 {
            let (_, entries, _, _) = learner
                .test_dead_round_snapshot(path)
                .await
                .expect("pre-clear snapshot must be readable");
            if entries.iter().any(|(subject, _, target)| {
                subject == &governance_id.to_string() && *target == tip1
            }) {
                before_clear = entries;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            before_clear.iter().any(|(subject, _, target)| {
                subject == &governance_id.to_string() && *target == tip1
            }),
            "{label}: worker {path} must retain tip1 records before Clear, got {before_clear:?}"
        );
    }
    // Second incarnation reuses generation 1 with a larger target.
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
        true,
    )
    .await
    .unwrap();
    let tip2 = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(
        tip2 > tip1,
        "{label}: second incarnation must advance the tip"
    );
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    // The new Run must clear the old records before any old answer
    // arrives, and pin the new target while alive.
    wait_pending_target(&learner, &governance_id, tip2, label).await;
    let mut clear_ok = false;
    for _ in 0..100 {
        let mut still_there = false;
        for path in &clear_paths {
            let (_, entries, _, _) = learner
                .test_dead_round_snapshot(path)
                .await
                .expect("clear snapshot must be readable");
            if entries
                .iter()
                .any(|(subject, _, _)| subject == &governance_id.to_string())
            {
                still_there = true;
                break;
            }
        }
        if !still_there {
            clear_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        clear_ok,
        "{label}: ClearDeadSupervisedRounds must be processed before any old answer"
    );
    assert!(
        learner
            .test_update_alive(governance_id.clone())
            .await
            .expect("updater must be readable"),
        "{label}: second round must be alive"
    );
    // Old batch reaching the first target while the second round is
    // alive: unknown after the clear, so late without fallback. The
    // updater shares the generation number and is notified, but the
    // partial tip keeps it alive without certifying.
    let mut ledger_old = Vec::new();
    for sn in 0..=tip1 {
        ledger_old.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .expect("ledger event must be readable"),
        );
    }
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger_old,
        true,
        1,
        worker_path.clone(),
    )
    .await;
    let decisions =
        wait_copy_decision_generation(&learner, &governance_id, tip1, 1, label)
            .await;
    assert!(
        decisions
            .iter()
            .any(|(generation, _, notified, late, fallback)| {
                *generation == 1 && *notified && *late && !*fallback
            }),
        "{label}: old batch must stay late without fallback after Clear, got {decisions:?}"
    );
    assert!(
        decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == &worker_path),
        "{label}: old decision must run on {worker_path}, got {decisions:?}"
    );
    get_subject(&learner, governance_id.clone(), Some(tip1), true)
        .await
        .expect("applied tip must be readable");
    assert!(
        learner
            .test_update_alive(governance_id.clone())
            .await
            .expect("updater must stay readable"),
        "{label}: second round must stay alive below its target"
    );
    let markers_before = learner
        .test_governance_pending_acquisitions(governance_id.clone())
        .await
        .expect("pending markers must be readable");
    for _ in 0..30 {
        let stable_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("stable count must be readable");
        assert_eq!(
            stable_count, 0,
            "{label} must acquire nothing, got {stable_count}"
        );
        let alive = learner
            .test_update_alive(governance_id.clone())
            .await
            .expect("liveness must stay readable");
        assert!(alive, "{label}: second round must stay alive");
        assert_eq!(
            learner
                .test_active_attempts_len()
                .await
                .expect("stable attempts must be readable"),
            0,
            "{label}: no attempts may remain during stability"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let markers_after = learner
        .test_governance_pending_acquisitions(governance_id.clone())
        .await
        .expect("pending markers must stay readable");
    assert_eq!(
        markers_after, markers_before,
        "{label}: markers must be conserved without fallback"
    );
    assert_eq!(
        learner
            .test_active_attempts_len()
            .await
            .expect("final attempts must be readable"),
        0,
        "{label}: no attempts may survive stability"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "{label}: no requesters may survive"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_reincarnation_alive_global_stays_silent() {
    run_reincarnation_alive_case(false, "reincarnation alive global").await;
}

#[test(tokio::test)]
async fn gov_copy_reincarnation_alive_subject_stays_silent() {
    run_reincarnation_alive_case(true, "reincarnation alive subject").await;
}

/// Reincarnation with two genuine stops: after the second real
/// exhaustion the snapshot holds a single target generation, the old
/// batch stays silent through a new per-subject delivery barrier, and
/// the authentic second target acquires exactly once.
async fn run_reincarnation_second_stop_case(label: &str) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let subject_path = format!("/user/node/distributor_{governance_id}");
    learner
        .test_ensure_distributor(governance_id.clone())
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let tip1 = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    wait_pending_target(&learner, &governance_id, tip1, label).await;
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    wait_update_stopped(&learner, &governance_id, label).await;
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
        true,
    )
    .await
    .unwrap();
    let tip2 = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(
        tip2 > tip1,
        "{label}: second incarnation must advance the tip"
    );
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_pending_target(&learner, &governance_id, tip2, label).await;
    let mut clear_ok = false;
    for _ in 0..100 {
        let mut still_there = false;
        for path in ["/user/node/distributor", &subject_path] {
            let (_, entries, _, _) = learner
                .test_dead_round_snapshot(path)
                .await
                .expect("clear snapshot must be readable");
            if entries
                .iter()
                .any(|(subject, _, _)| subject == &governance_id.to_string())
            {
                still_there = true;
                break;
            }
        }
        if !still_there {
            clear_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        clear_ok,
        "{label}: ClearDeadSupervisedRounds must be processed before the second exhaustion"
    );
    // Second genuine exhaustion with the new target.
    let holds_before = learner
        .test_update_retry_exhausted_hold_count()
        .await
        .expect("exhausted holds must be readable");
    let mut parked_twice = false;
    for _ in 0..450 {
        let holds = learner
            .test_update_retry_exhausted_hold_count()
            .await
            .expect("exhausted holds must stay readable");
        if holds > holds_before {
            parked_twice = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        parked_twice,
        "{label}: second incarnation must park at exhaustion, holds stayed {holds_before}"
    );
    let round2 = newest_held_request_round(&learner).await;
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    wait_update_stopped(&learner, &governance_id, label).await;
    // Single target generation: the old target must be gone from both
    // workers, every recorded generation pins the new one.
    let first2 = round2.saturating_sub(7).max(1);
    let mut single_ok = false;
    for _ in 0..100 {
        let mut ok = true;
        for path in ["/user/node/distributor", &subject_path] {
            let (_, entries, _, _) = learner
                .test_dead_round_snapshot(path)
                .await
                .expect("second-stop snapshot must be readable");
            let mut generations: Vec<u64> = Vec::new();
            for (subject, generation, entry_target) in &entries {
                if subject == &governance_id.to_string() {
                    if *entry_target != tip2 {
                        ok = false;
                        break;
                    }
                    generations.push(*generation);
                }
            }
            if !ok {
                break;
            }
            generations.sort_unstable();
            let expected: Vec<u64> = (first2..=round2).collect();
            if generations != expected {
                ok = false;
                break;
            }
        }
        if ok {
            single_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        single_ok,
        "{label}: both workers must pin only generations {first2}..={round2} to {tip2}"
    );
    // Repeat the old tip through a new per-subject delivery barrier:
    // unknown after the clear and below the new target, no fallback.
    let mut ledger_old = Vec::new();
    for sn in 0..=tip1 {
        ledger_old.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .expect("ledger event must be readable"),
        );
    }
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger_old,
        true,
        1,
        subject_path.clone(),
    )
    .await;
    let repeat_decisions = wait_copy_decision(
        &learner,
        &governance_id,
        tip1,
        1,
        false,
        true,
        false,
        label,
    )
    .await;
    assert!(
        repeat_decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == &subject_path),
        "{label}: repeat must run on {subject_path}, got {repeat_decisions:?}"
    );
    get_subject(&learner, governance_id.clone(), Some(tip1), true)
        .await
        .expect("applied tip must be readable");
    assert_eq!(
        learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("repeat count must be readable"),
        0,
        "{label}: old tip must not acquire after the second stop"
    );
    // Authentic second target acquires exactly once, on its own
    // generation and tip, without reusing a historic decision. Only
    // the not-yet-applied suffix travels: the old repeat already
    // landed the prefix, so a full re-inject would be discarded as a
    // duplicate instead of proving the new delivery.
    let mut ledger_new = Vec::new();
    for sn in (tip1 + 1)..=tip2 {
        ledger_new.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .expect("ledger event must be readable"),
        );
    }
    assert!(
        !ledger_new.is_empty(),
        "{label}: authentic suffix must not be empty"
    );
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger_new,
        true,
        round2,
    )
    .await;
    let new_decisions = wait_copy_decision(
        &learner,
        &governance_id,
        tip2,
        round2,
        false,
        false,
        true,
        label,
    )
    .await;
    assert!(
        new_decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == "/user/node/distributor"),
        "{label}: authentic target must run on the global worker, got {new_decisions:?}"
    );
    get_subject(&learner, governance_id.clone(), Some(tip2), true)
        .await
        .expect("authentic tip must be readable");
    wait_deferred_count(&learner, governance_id.clone(), 1).await;
    let markers_after = learner
        .test_governance_pending_acquisitions(governance_id.clone())
        .await
        .expect("pending markers must be readable");
    assert!(
        markers_after.is_empty(),
        "{label}: authentic acquisition must clear pending markers, got {markers_after:?}"
    );
    for _ in 0..30 {
        let stable_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("stable count must be readable");
        assert_eq!(
            stable_count, 1,
            "{label} must stay at one, got {stable_count}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        learner
            .test_active_attempts_len()
            .await
            .expect("active attempts must be readable"),
        0,
        "{label}: no copy attempts may survive"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "{label}: no requesters may survive"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_reincarnation_second_stop_repeats_silent_acquires_new() {
    run_reincarnation_second_stop_case("reincarnation second stop").await;
}

/// Per-subject worker absent: without EnsureDistributor the

/// Per-subject worker absent: without EnsureDistributor the
/// per-subject path has no actor and no record. A batch addressed
/// there must not acquire, must not create resources and must leave
/// the node healthy.
#[test(tokio::test)]
async fn gov_copy_dead_round_subject_worker_absent_stays_silent() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    assert!(
        !learner
            .test_has_distributor(governance_id.clone())
            .await
            .unwrap(),
        "per-subject worker must start absent"
    );
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    // Record only on the global worker; the per-subject worker stays
    // absent with no record.
    learner
        .test_note_dead_supervised_round(governance_id.clone(), 9, tip)
        .await
        .unwrap();
    // Below target so the global worker also stays silent: a zero
    // count alone cannot mask a per-subject fallback, and the worker
    // must still be absent afterwards with no resources.
    let below = tip.saturating_sub(1);
    let base_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("baseline count must be readable");
    let mut ledger = Vec::new();
    for sn in 0..=below {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    // Delivery to the absent per-subject path must not create a
    // fallback: the actor does not exist and no record confirms it.
    let receiver =
        PublicKey::from_str(learner.public_key()).expect("node public key");
    let message = NetworkMessage::new(
        ComunicateInfo {
            request_id: String::new(),
            version: 9,
            receiver,
            receiver_actor: format!("/user/node/distributor_{governance_id}"),
        },
        ActorMessage::DistributionLedgerRes {
            ledger,
            is_all: true,
            transfer_event: None,
            expected_governance_id: Some(governance_id.clone()),
        },
    );
    learner
        .test_inject_inbound(message, &owner_key)
        .await
        .unwrap();
    let mut last_count: u64;
    for _ in 0..30 {
        last_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("absent-worker count must be readable");
        assert_eq!(
            last_count, base_count,
            "absent worker must not add an acquisition, got {last_count} vs baseline {base_count}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("absent-worker final count must be readable");
    assert_eq!(
        final_count, base_count,
        "absent worker must stay silent, got {final_count} vs baseline {base_count}"
    );
    // The delivery may have materialised the worker to process the
    // batch, but it must hold no dead record: the absent path stays
    // unknown and fail-closed.
    let worker_path = format!("/user/node/distributor_{governance_id}");
    if learner
        .test_has_distributor(governance_id.clone())
        .await
        .unwrap()
    {
        let (_, _, _, per_total) = learner
            .test_dead_round_snapshot(&worker_path)
            .await
            .expect("per-subject snapshot must be readable");
        assert_eq!(
            per_total, 0,
            "absent worker must hold no record, got {per_total}"
        );
    }
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "absent worker must leave no requesters"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// Absent per-subject worker with a never-recorded generation: the batch
/// addressed to the missing worker falls through to the global worker on
/// the real inbound path, which classifies it unknown fail-closed. The
/// decision must name the global worker, the per-subject worker must
/// stay absent and record-less, and no fallback may run below, at or
/// above the tip.
async fn run_absent_unknown_case(boundary: Boundary, label: &str) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    assert!(
        !learner
            .test_has_distributor(governance_id.clone())
            .await
            .unwrap(),
        "{label}: per-subject worker must start absent"
    );
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    // Record-first without ever creating the per-subject worker: the
    // learner gets a governance view (needed to authorize the batch)
    // while its ledger stays empty and the subject path stays absent.
    // The global worker records the real exhaustion.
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    wait_pending_target(&learner, &governance_id, tip, label).await;
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    wait_update_stopped(&learner, &governance_id, label).await;
    assert!(
        !learner
            .test_has_distributor(governance_id.clone())
            .await
            .unwrap(),
        "{label}: per-subject worker must stay absent through the exhaustion"
    );
    let inject_tip = match boundary {
        Boundary::Below => tip.saturating_sub(1),
        Boundary::At => tip,
        Boundary::Above => {
            emit_fact(
                &owner,
                governance_id.clone(),
                json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
                true,
            )
            .await
            .unwrap();
            let tip_above =
                get_subject(&owner, governance_id.clone(), None, true)
                    .await
                    .unwrap()
                    .sn;
            assert!(
                tip_above > tip,
                "{label}: extra fact must advance the tip past {tip}"
            );
            tip_above
        }
    };
    // A generation no round ever recorded: unknown on every worker.
    // The batch travels the real inbound path addressed to the absent
    // per-subject worker and must fall through to the global one.
    let unknown_generation = 50u64;
    let mut ledger = Vec::new();
    for sn in 0..=inject_tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    let receiver =
        PublicKey::from_str(learner.public_key()).expect("node public key");
    let message = NetworkMessage::new(
        ComunicateInfo {
            request_id: String::new(),
            version: unknown_generation,
            receiver,
            receiver_actor: format!("/user/node/distributor_{governance_id}"),
        },
        ActorMessage::DistributionLedgerRes {
            ledger,
            is_all: true,
            transfer_event: None,
            expected_governance_id: Some(governance_id.clone()),
        },
    );
    learner
        .test_inject_inbound(message, &owner_key)
        .await
        .unwrap();
    // The real decision runs on the global fallback worker, late
    // without fallback; nothing may be attributed to the absent path.
    let decisions = wait_copy_decision(
        &learner,
        &governance_id,
        inject_tip,
        unknown_generation,
        false,
        true,
        false,
        label,
    )
    .await;
    assert!(
        decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == "/user/node/distributor"),
        "{label}: unknown decision must run on the global worker, got {decisions:?}"
    );
    assert!(
        !decisions.iter().any(|(_, worker, _, _, _)| worker
            == &format!("/user/node/distributor_{governance_id}")),
        "{label}: absent path must decide nothing, got {decisions:?}"
    );
    get_subject(&learner, governance_id.clone(), Some(inject_tip), true)
        .await
        .expect("applied tip must be readable");
    for _ in 0..30 {
        let stable_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("stable count must be readable");
        assert_eq!(
            stable_count, 0,
            "{label} must acquire nothing, got {stable_count}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !learner
            .test_has_distributor(governance_id.clone())
            .await
            .unwrap()
            || learner
                .test_dead_round_snapshot(&format!(
                    "/user/node/distributor_{governance_id}"
                ))
                .await
                .expect("per-subject snapshot must be readable")
                .3
                == 0,
        "{label}: per-subject worker must stay absent or record-less"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "{label}: no requesters may survive"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_absent_unknown_below_silent() {
    run_absent_unknown_case(Boundary::Below, "absent unknown below").await;
}

#[test(tokio::test)]
async fn gov_copy_absent_unknown_at_silent() {
    run_absent_unknown_case(Boundary::At, "absent unknown at").await;
}

#[test(tokio::test)]
async fn gov_copy_absent_unknown_above_silent() {
    run_absent_unknown_case(Boundary::Above, "absent unknown above").await;
}

/// Per-subject record missing while global is known: the per-subject
/// worker must treat the round as unknown fail-closed in below, at
/// and above, never running a fallback for an untracked round.
async fn run_subject_unknown_case(inject_tip: u64, label: &str) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    let worker_path = format!("/user/node/distributor_{governance_id}");
    learner
        .test_ensure_distributor(governance_id.clone())
        .await
        .unwrap();
    // Record only globally, simulating a failed per-subject ask that
    // kept the warning path: the subject worker stays unknown.
    learner
        .test_note_dead_supervised_round(governance_id.clone(), 11, tip)
        .await
        .unwrap();
    let (_, _, per_order, per_total) = learner
        .test_dead_round_snapshot(&worker_path)
        .await
        .expect("per-subject snapshot must be readable");
    assert_eq!(
        per_total, 0,
        "{label}: per-subject worker must hold no record, got {per_total}"
    );
    assert!(
        per_order.is_empty(),
        "{label}: per-subject order must be empty"
    );
    let mut ledger = Vec::new();
    for sn in 0..=inject_tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        11,
        worker_path.clone(),
    )
    .await;
    let mut decisions = Vec::new();
    for _ in 0..100 {
        decisions = learner
            .test_copy_decisions_with_worker(governance_id.clone(), inject_tip)
            .await
            .expect("unknown decisions must be readable");
        if decisions
            .iter()
            .any(|(generation, worker, _, late, fallback)| {
                *generation == 11
                    && worker == &worker_path
                    && *late
                    && !fallback
            })
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        decisions
            .iter()
            .any(|(generation, worker, _, late, fallback)| {
                *generation == 11
                    && worker == &worker_path
                    && *late
                    && !fallback
            }),
        "{label}: unknown per-subject must stay fail-closed, got {decisions:?}"
    );
    let mut last_count: u64;
    for _ in 0..30 {
        last_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("unknown stable count must be readable");
        assert_eq!(last_count, 0, "{label} must stay silent, got {last_count}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("unknown final count must be readable");
    assert_eq!(final_count, 0, "{label} must acquire nothing");
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_subject_unknown_below_silent() {
    run_subject_unknown_case(2, "subject unknown below").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_subject_unknown_at_silent() {
    // Tip is 3 in this fixture (genesis + learner + A + B).
    run_subject_unknown_case(3, "subject unknown at").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_subject_unknown_above_silent() {
    // Above still fail-closed when the subject worker is unknown:
    // an untracked round never runs a fallback, even past target.
    // Tip is 3; inject 4 by adding one more member fact via the
    // shared helper path (record target stays 3).
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    let worker_path = format!("/user/node/distributor_{governance_id}");
    learner
        .test_ensure_distributor(governance_id.clone())
        .await
        .unwrap();
    learner
        .test_note_dead_supervised_round(governance_id.clone(), 11, tip)
        .await
        .unwrap();
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
        true,
    )
    .await
    .unwrap();
    let tip_above = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(tip_above > tip, "extra must advance the tip");
    let mut ledger = Vec::new();
    for sn in 0..=tip_above {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        11,
        worker_path.clone(),
    )
    .await;
    let mut decisions = Vec::new();
    for _ in 0..100 {
        decisions = learner
            .test_copy_decisions_with_worker(governance_id.clone(), tip_above)
            .await
            .expect("unknown above decisions must be readable");
        if decisions
            .iter()
            .any(|(generation, worker, _, late, fallback)| {
                *generation == 11
                    && worker == &worker_path
                    && *late
                    && !fallback
            })
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        decisions
            .iter()
            .any(|(generation, worker, _, late, fallback)| {
                *generation == 11
                    && worker == &worker_path
                    && *late
                    && !fallback
            }),
        "unknown above must stay fail-closed, got {decisions:?}"
    );
    let mut last_count: u64;
    for _ in 0..30 {
        last_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("unknown above count must be readable");
        assert_eq!(last_count, 0, "unknown above must stay silent");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// `NoteDead` fails once with the worker alive: the `ask` surfaces a
/// real error, the updater still stops, and the missing round stays
/// fail-closed below, at and above target. The worker keeps serving
/// afterwards.
#[test(tokio::test)]
async fn gov_copy_dead_round_ask_fails_fail_closed() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(tip == 3, "fixture must pin tip 3, got {tip}");
    let worker_path = format!("/user/node/distributor_{governance_id}");
    learner
        .test_ensure_distributor(governance_id.clone())
        .await
        .unwrap();
    assert!(
        learner
            .test_has_distributor(governance_id.clone())
            .await
            .expect("distributor liveness must be readable"),
        "per-subject worker must be alive before arming the fault"
    );
    // Direct proof with a fake subject: the `ask` fails with the exact
    // error while the worker stays alive, and the record is missing.
    let fake = ave_common::identity::DigestIdentifier::new(
        ave_common::identity::HashAlgorithm::Blake3,
        vec![0xAAu8; 32],
    )
    .unwrap();
    learner
        .test_fail_next_note_dead_on(&worker_path, 7)
        .await
        .unwrap();
    let direct_err = learner
        .test_note_dead_supervised_round_on(&worker_path, fake.clone(), 7, tip)
        .await
        .expect_err("armed note dead must fail the ask");
    assert!(
        format!("{direct_err:?}").contains("dead-round record failed"),
        "direct ask must surface the exact record error, got {direct_err:?}"
    );
    let mut last_failures = Vec::new();
    for _ in 0..100 {
        last_failures = learner
            .test_dead_record_failures()
            .await
            .expect("dead failures must be readable");
        if last_failures.iter().any(|(worker, subject, generation)| {
            worker == &worker_path
                && subject == &fake.to_string()
                && *generation == 7
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        last_failures.iter().any(|(worker, subject, generation)| {
            worker == &worker_path
                && subject == &fake.to_string()
                && *generation == 7
        }),
        "worker must record the consumed fault exactly once, got {last_failures:?}"
    );
    assert_eq!(
        last_failures
            .iter()
            .filter(|(worker, subject, generation)| {
                worker == &worker_path
                    && subject == &fake.to_string()
                    && *generation == 7
            })
            .count(),
        1,
        "fault must be one-shot, got {last_failures:?}"
    );
    let (_, fake_entries, _, _) = learner
        .test_dead_round_snapshot(&worker_path)
        .await
        .expect("per-subject snapshot must be readable");
    assert!(
        !fake_entries.iter().any(|(subject, generation, _)| {
            subject == &fake.to_string() && *generation == 7
        }),
        "failed record must leave no entry, got {fake_entries:?}"
    );
    // The same worker receives right after: the fault was punctual.
    learner
        .test_note_dead_supervised_round_on(&worker_path, fake.clone(), 7, tip)
        .await
        .expect("worker must receive after the punctual failure");
    let mut last_entries = Vec::new();
    for _ in 0..100 {
        let (_, entries, _, _) = learner
            .test_dead_round_snapshot(&worker_path)
            .await
            .expect("recovery snapshot must be readable");
        if entries.iter().any(|(subject, generation, _)| {
            subject == &fake.to_string() && *generation == 7
        }) {
            last_entries = entries;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        last_entries.iter().any(|(subject, generation, target)| {
            subject == &fake.to_string() && *generation == 7 && *target == tip
        }),
        "worker must hold the retry record with the same target, got {last_entries:?}"
    );
    let after_recovery = learner
        .test_dead_record_failures()
        .await
        .expect("failures after recovery must be readable");
    assert_eq!(
        after_recovery.len(),
        1,
        "recovery record must not add a failure, got {after_recovery:?}"
    );
    // Exhaustion with the per-subject `ask` armed for the live round:
    // the global worker records, the per-subject one fails, and the
    // updater still stops.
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;
    assert!(round >= 1, "live round must be readable, got {round}");
    learner
        .test_fail_next_note_dead_on(&worker_path, round)
        .await
        .unwrap();
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    let mut last_alive = true;
    for _ in 0..100 {
        last_alive = learner
            .test_update_alive(governance_id.clone())
            .await
            .expect("updater liveness must be readable");
        if !last_alive {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!last_alive, "updater must stop after the failed record");
    let mut last_global = Vec::new();
    for _ in 0..100 {
        let (_, entries, _, _) = learner
            .test_dead_round_snapshot("/user/node/distributor")
            .await
            .expect("global snapshot must be readable");
        if entries.iter().any(|(subject, generation, _)| {
            subject == &governance_id.to_string() && *generation == round
        }) {
            last_global = entries;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        last_global.iter().any(|(subject, generation, target)| {
            subject == &governance_id.to_string()
                && *generation == round
                && *target == tip
        }),
        "global worker must hold the dead round, got {last_global:?}"
    );
    let mut last_failures_two = Vec::new();
    for _ in 0..100 {
        last_failures_two = learner
            .test_dead_record_failures()
            .await
            .expect("exhaustion failures must be readable");
        if last_failures_two
            .iter()
            .any(|(worker, subject, generation)| {
                worker == &worker_path
                    && subject == &governance_id.to_string()
                    && *generation == round
            })
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        last_failures_two
            .iter()
            .any(|(worker, subject, generation)| {
                worker == &worker_path
                    && subject == &governance_id.to_string()
                    && *generation == round
            }),
        "per-subject ask must fail exactly once for the live round, got {last_failures_two:?}"
    );
    assert_eq!(
        last_failures_two
            .iter()
            .filter(|(worker, subject, generation)| {
                worker == &worker_path
                    && subject == &governance_id.to_string()
                    && *generation == round
            })
            .count(),
        1,
        "live-round fault must be one-shot, got {last_failures_two:?}"
    );
    let (_, per_entries, _, _) = learner
        .test_dead_round_snapshot(&worker_path)
        .await
        .expect("per-subject snapshot must be readable after stop");
    assert!(
        !per_entries.iter().any(|(subject, generation, _)| {
            subject == &governance_id.to_string() && *generation == round
        }),
        "failed per-subject record must stay missing, got {per_entries:?}"
    );
    assert!(
        learner
            .test_has_distributor(governance_id.clone())
            .await
            .expect("worker liveness after stop must be readable"),
        "per-subject worker must stay alive after its ask failed"
    );
    // Fail-closed below, at and above target with the unknown round:
    // every late batch is late without fallback and acquires nothing.
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
        true,
    )
    .await
    .unwrap();
    let tip_above = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(tip_above > tip, "extra fact must advance the tip");
    let mut applied_tip: Option<u64> = None;
    for inject_tip in [tip.saturating_sub(1), tip, tip_above] {
        let from_sn = applied_tip.map(|t| t + 1).unwrap_or(0);
        assert!(
            from_sn <= inject_tip,
            "suffix must advance, from {from_sn} to {inject_tip}"
        );
        let mut ledger = Vec::new();
        for sn in from_sn..=inject_tip {
            ledger.push(
                owner
                    .test_get_ledger_event(governance_id.clone(), sn)
                    .await
                    .unwrap(),
            );
        }
        inject_gov_batch_to(
            &learner,
            &owner_key,
            governance_id.clone(),
            ledger,
            true,
            round,
            worker_path.clone(),
        )
        .await;
        let mut last_decision = Vec::new();
        for _ in 0..100 {
            last_decision = learner
                .test_copy_decisions_with_worker(
                    governance_id.clone(),
                    inject_tip,
                )
                .await
                .expect("copy decisions must be readable");
            if last_decision.iter().any(
                |(generation, worker, _, late, fallback)| {
                    *generation == round
                        && worker == &worker_path
                        && *late
                        && !fallback
                },
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            last_decision.iter().any(
                |(generation, worker, _, late, fallback)| {
                    *generation == round
                        && worker == &worker_path
                        && *late
                        && !fallback
                }
            ),
            "unknown round {round} at tip {inject_tip} must stay fail-closed, got {last_decision:?}"
        );
        let mut last_count = 0u64;
        for _ in 0..30 {
            last_count = learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .expect("stable count must be readable");
            assert_eq!(
                last_count, 0,
                "unknown round must not acquire at tip {inject_tip}, got {last_count}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            last_count, 0,
            "unknown round must stay silent at tip {inject_tip}"
        );
        applied_tip = Some(inject_tip);
    }
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "failed record must leave no requesters"
    );
    // The same per-subject worker receives after the exhaustion
    // failure: a new generation records with its target.
    learner
        .test_note_dead_supervised_round_on(
            &worker_path,
            governance_id.clone(),
            round.saturating_add(1),
            tip,
        )
        .await
        .expect("worker must receive after exhaustion failure");
    let mut last_recovery = Vec::new();
    for _ in 0..100 {
        let (_, entries, _, _) = learner
            .test_dead_round_snapshot(&worker_path)
            .await
            .expect("post-exhaustion snapshot must be readable");
        if entries.iter().any(|(subject, generation, _)| {
            subject == &governance_id.to_string()
                && *generation == round.saturating_add(1)
        }) {
            last_recovery = entries;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        last_recovery.iter().any(|(subject, generation, target)| {
            subject == &governance_id.to_string()
                && *generation == round.saturating_add(1)
                && *target == tip
        }),
        "worker must hold the post-failure record, got {last_recovery:?}"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

async fn run_late_race_case(
    to_per_subject: bool,
    inject_last_sn: Option<u64>,
    expect_count: u64,
    label: &str,
) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B", "C", "D"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let round = newest_held_request_round(&learner).await;
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    let last = inject_last_sn.unwrap_or(tip);
    let mut ledger = Vec::new();
    for sn in 0..=last {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    // Race the batch before the dead-round record: no artificial wait
    // for registration, the record must still win via confirmation.
    let actor = if to_per_subject {
        learner
            .test_ensure_distributor(governance_id.clone())
            .await
            .unwrap();
        format!("/user/node/distributor_{governance_id}")
    } else {
        "/user/node/distributor".to_owned()
    };
    inject_gov_batch_to(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        round - 1,
        actor,
    )
    .await;
    // Wait for the injected prefix to be applied before releasing the
    // stop: without this barrier a below-target batch may still be in
    // flight when the deferred count is read, leaving no governance
    // actor and failing on introspection instead of the mechanism.
    get_subject(&learner, governance_id.clone(), Some(last), true)
        .await
        .unwrap();
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    if expect_count > 0 {
        wait_deferred_count(&learner, governance_id.clone(), expect_count)
            .await;
    } else {
        let mut last: u64;
        for _ in 0..30 {
            last = learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .expect("deferred count must be readable");
            assert_eq!(last, 0, "{label} must acquire nothing");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let final_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("final deferred count must be readable");
    assert_eq!(
        final_count, expect_count,
        "{label} must acquire exactly {expect_count}, got {final_count}"
    );
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_late_supervised_global_at_target() {
    run_late_race_case(false, None, 1, "global at target").await;
}

#[test(tokio::test)]
async fn gov_copy_late_supervised_global_below_target() {
    let tip_probe = {
        let (mut nodes, _dirs) =
            create_nodes_and_connections(CreateNodesAndConnectionsConfig {
                bootstrap: vec![vec![]],
                addressable: vec![vec![0]],
                always_accept: true,
                update_sync: Some(fast_update_sync()),
                is_service: false,
                ..Default::default()
            })
            .await;
        let owner = nodes[0].api.clone();
        let learner = nodes[1].api.clone();
        let governance_id =
            create_and_authorize_governance(&owner, vec![&learner]).await;
        emit_fact(
            &owner,
            governance_id.clone(),
            json!({
                "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
                "roles": {"governance": {"add": {"witness": ["Learner"]}}},
            }),
            true,
        )
        .await
        .unwrap();
        for name in ["A", "B", "C", "D"] {
            let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
                .public_key()
                .to_string();
            emit_fact(&owner, governance_id.clone(), serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}), true).await.unwrap();
        }
        let tip = get_subject(&owner, governance_id.clone(), None, true)
            .await
            .unwrap()
            .sn;
        for node in nodes.iter_mut() {
            node.token.cancel();
        }
        join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut()))
            .await;
        tip
    };
    run_late_race_case(false, Some(tip_probe - 1), 0, "global below target")
        .await;
}

#[test(tokio::test)]
async fn gov_copy_late_supervised_subject_below_target() {
    let tip_probe = {
        let (mut nodes, _dirs) =
            create_nodes_and_connections(CreateNodesAndConnectionsConfig {
                bootstrap: vec![vec![]],
                addressable: vec![vec![0]],
                always_accept: true,
                update_sync: Some(fast_update_sync()),
                is_service: false,
                ..Default::default()
            })
            .await;
        let owner = nodes[0].api.clone();
        let learner = nodes[1].api.clone();
        let governance_id =
            create_and_authorize_governance(&owner, vec![&learner]).await;
        emit_fact(
            &owner,
            governance_id.clone(),
            json!({
                "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
                "roles": {"governance": {"add": {"witness": ["Learner"]}}},
            }),
            true,
        )
        .await
        .unwrap();
        for name in ["A", "B", "C", "D"] {
            let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
                .public_key()
                .to_string();
            emit_fact(&owner, governance_id.clone(), serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}), true).await.unwrap();
        }
        let tip = get_subject(&owner, governance_id.clone(), None, true)
            .await
            .unwrap()
            .sn;
        for node in nodes.iter_mut() {
            node.token.cancel();
        }
        join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut()))
            .await;
        tip
    };
    run_late_race_case(
        true,
        Some(tip_probe - 1),
        0,
        "per-subject below target",
    )
    .await;
}

#[test(tokio::test)]
async fn gov_copy_late_supervised_subject_at_target() {
    run_late_race_case(true, None, 1, "per-subject at target").await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_evicts_oldest_generation_fail_closed() {
    // Nine generations for one subject keep only the last eight: the
    // evicted oldest stays fail-closed even at the target.
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    // Fill the per-subject window and evict generation 10. No updater
    // runs here: the worker alone must stay fail-closed for the evicted
    // generation and keep the legitimate fallback for the kept one.
    for generation in 10..=18u64 {
        learner
            .test_note_dead_supervised_round(
                governance_id.clone(),
                generation,
                tip,
            )
            .await
            .unwrap();
    }
    // Snapshot proves the bound: exactly 11..=18 retained, 10 evicted.
    let mut last_snapshot = None;
    for _ in 0..100 {
        let (worker, entries, order, total) = learner
            .test_dead_round_snapshot("/user/node/distributor")
            .await
            .expect("dead snapshot must be readable");
        assert!(
            worker.ends_with("/distributor"),
            "snapshot must come from the global worker, got {worker}"
        );
        if entries.len() == 8 && total == 1 {
            last_snapshot = Some((entries, order, total));
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (entries, order, total) =
        last_snapshot.expect("dead window must settle to eight entries");
    assert_eq!(total, 1, "one subject must be tracked, got {total}");
    assert_eq!(order.len(), 1, "order must hold one subject, got {order:?}");
    assert_eq!(
        order[0],
        governance_id.to_string(),
        "order must hold the real subject"
    );
    let mut generations: Vec<u64> = entries
        .iter()
        .map(|(_, generation, _)| *generation)
        .collect();
    generations.sort();
    assert_eq!(
        generations,
        vec![11, 12, 13, 14, 15, 16, 17, 18],
        "window must retain exactly 11..=18, got {generations:?}"
    );
    assert!(
        !generations.contains(&10),
        "evicted generation 10 must be absent"
    );
    for (_, _, target) in entries.iter() {
        assert_eq!(*target, tip, "every retained entry pins {tip}");
    }
    // Evicted generation at the target stays fail-closed: full prefix
    // reaches the target but runs no fallback.
    let mut ledger_at = Vec::new();
    for sn in 0..=tip {
        ledger_at.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger_at,
        true,
        10,
    )
    .await;
    let mut last_decision = Vec::new();
    for _ in 0..100 {
        last_decision = learner
            .test_copy_decisions_with_worker(governance_id.clone(), tip)
            .await
            .expect("copy decisions must be readable");
        if last_decision
            .iter()
            .any(|(generation, _, _, late, fallback)| {
                *generation == 10 && *late && !fallback
            })
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        last_decision
            .iter()
            .any(|(generation, worker, _, late, fallback)| {
                *generation == 10
                    && worker.ends_with("/distributor")
                    && *late
                    && !fallback
            }),
        "evicted 10 at target must decide late without fallback, got {last_decision:?}"
    );
    let mut last_count = 0;
    for _ in 0..30 {
        last_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("deferred count must be readable");
        assert_eq!(
            last_count, 0,
            "evicted generation must stay fail-closed, got {last_count}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        last_count, 0,
        "evicted oldest at target must not acquire, got {last_count}"
    );
    // Above target with the evicted generation also stays fail-closed.
    emit_fact(
        &owner,
        governance_id.clone(),
        serde_json::json!({"members": {"add": [{"name": "Extra", "key": KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key().to_string()}]}}),
        true,
    )
    .await
    .unwrap();
    let tip_above = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert!(tip_above > tip, "extra fact must advance the tip");
    let mut ledger_above = Vec::new();
    for sn in 0..=tip_above {
        ledger_above.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger_above,
        true,
        10,
    )
    .await;
    let mut last_above = Vec::new();
    for _ in 0..100 {
        last_above = learner
            .test_copy_decisions_with_worker(governance_id.clone(), tip_above)
            .await
            .expect("above decisions must be readable");
        if last_above.iter().any(|(generation, _, _, late, fallback)| {
            *generation == 10 && *late && !fallback
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        last_above.iter().any(|(generation, _, _, late, fallback)| {
            *generation == 10 && *late && !fallback
        }),
        "evicted 10 above target must stay fail-closed, got {last_above:?}"
    );
    let mut last_stable;
    for _ in 0..30 {
        last_stable = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("stable count must be readable");
        assert_eq!(
            last_stable, 0,
            "evicted above must not acquire, got {last_stable}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let final_stable = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("final count must be readable");
    assert_eq!(
        final_stable, 0,
        "count must stay at zero, got {final_stable}"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "no auxiliary requesters may survive the evicted runs"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_kept_generation_acquires_at_target() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    for generation in 10..=18u64 {
        learner
            .test_note_dead_supervised_round(
                governance_id.clone(),
                generation,
                tip,
            )
            .await
            .unwrap();
    }
    let mut ledger = Vec::new();
    for sn in 0..=tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        18,
    )
    .await;
    get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();
    wait_deferred_count(&learner, governance_id.clone(), 1).await;
    let kept_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("kept deferred count must be readable");
    assert_eq!(
        kept_count, 1,
        "kept newest at target keeps the legitimate fallback, got {kept_count}"
    );
    let mut decisions = Vec::new();
    for _ in 0..100 {
        decisions = learner
            .test_copy_decisions_with_worker(governance_id.clone(), tip)
            .await
            .expect("kept decisions must be readable");
        if decisions.iter().any(|(generation, _, _, late, fallback)| {
            *generation == 18 && !late && *fallback
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        decisions
            .iter()
            .any(|(generation, worker, _, late, fallback)| {
                *generation == 18
                    && worker.ends_with("/distributor")
                    && !late
                    && *fallback
            }),
        "kept 18 at target must run the fallback, got {decisions:?}"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_evicts_oldest_subject_fail_closed() {
    // 257 subjects keep only 256: the evicted subject stays fail-closed.
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    // Real subject first, then 256 fakes to evict it. No updater runs:
    // the worker alone must stay fail-closed for the evicted subject.
    learner
        .test_note_dead_supervised_round(governance_id.clone(), 1, tip)
        .await
        .unwrap();
    for i in 0..256u32 {
        let mut bytes = vec![0u8; 32];
        bytes[0] = (i & 0xff) as u8;
        bytes[1] = ((i >> 8) & 0xff) as u8;
        bytes[2] = 0xff;
        let fake = ave_common::identity::DigestIdentifier::new(
            ave_common::identity::HashAlgorithm::Blake3,
            bytes,
        )
        .unwrap();
        learner
            .test_note_dead_supervised_round(fake, 1, 1)
            .await
            .unwrap();
    }
    // Snapshot proves the bound: 256 subjects, real evicted, order intact.
    let mut last_snapshot = None;
    for _ in 0..100 {
        let (worker, entries, order, total) = learner
            .test_dead_round_snapshot("/user/node/distributor")
            .await
            .expect("subject snapshot must be readable");
        assert!(
            worker.ends_with("/distributor"),
            "snapshot must come from the global worker, got {worker}"
        );
        if total == 256 {
            last_snapshot = Some((entries, order, total));
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (entries, order, total) =
        last_snapshot.expect("subject window must settle to 256");
    assert_eq!(total, 256, "window must hold 256 subjects, got {total}");
    assert_eq!(order.len(), 256, "order must hold 256, got {}", order.len());
    assert!(
        !order.contains(&governance_id.to_string()),
        "real subject must be evicted"
    );
    assert!(
        !entries
            .iter()
            .any(|(subject, _, _)| subject == &governance_id.to_string()),
        "evicted subject must have no retained generations"
    );
    assert_eq!(
        entries.len(),
        256,
        "256 fakes must each retain one entry, got {}",
        entries.len()
    );
    // The really evicted generation at the target stays fail-closed.
    // Use generation 1 (the evicted record), not an unknown generation 2.
    let mut ledger_at = Vec::new();
    for sn in 0..=tip {
        ledger_at.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger_at,
        true,
        1,
    )
    .await;
    let mut last_decision = Vec::new();
    for _ in 0..100 {
        last_decision = learner
            .test_copy_decisions_with_worker(governance_id.clone(), tip)
            .await
            .expect("evicted subject decisions must be readable");
        if last_decision
            .iter()
            .any(|(_, _, _, late, fallback)| *late && !fallback)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        last_decision
            .iter()
            .any(|(_, _, _, late, fallback)| *late && !fallback),
        "evicted subject at target must stay fail-closed, got {last_decision:?}"
    );
    let mut last_count = 0;
    for _ in 0..30 {
        last_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("evicted subject count must be readable");
        assert_eq!(
            last_count, 0,
            "evicted subject must stay fail-closed, got {last_count}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        last_count, 0,
        "evicted oldest subject at target must not acquire, got {last_count}"
    );
    // Reinsertion bound: the window never exceeds 256 even after the
    // evicted batch applied its ledger.
    let total_after = learner
        .test_dead_round_snapshot("/user/node/distributor")
        .await
        .expect("snapshot after evicted run must be readable")
        .3;
    assert!(
        total_after <= 256,
        "window must never exceed 256 subjects, got {total_after}"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "no auxiliary requesters may survive the evicted subject run"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// Real 256-subject eviction and reinsertion in one fixture: a genuine
/// exhaustion records the real subject, 256 fake records evict it
/// (absence proven, zero appearances, order without it), an evicted
/// below-tip batch stays fail-closed, then a real reinsertion restores
/// exactly one entry with the right target at the tail while the
/// window stays at 256, and the suffix at the target acquires once.
#[test(tokio::test)]
async fn gov_copy_real_256_reinsert_acquires_at_target() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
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
    learner
        .test_pause_update_retry_exhausted(true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    wait_update_retry_exhausted(&learner).await;
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    wait_pending_target(&learner, &governance_id, tip, "256 setup").await;
    learner
        .test_pause_update_retry_exhausted(false)
        .await
        .unwrap();
    wait_update_stopped(&learner, &governance_id, "256 setup").await;
    // Real record first: the genuine exhaustion must be visible before
    // any fake lands.
    let mut real_ok = false;
    for _ in 0..100 {
        let (_, entries, _, _) = learner
            .test_dead_round_snapshot("/user/node/distributor")
            .await
            .expect("real record must be readable");
        if entries.iter().any(|(subject, _, entry_target)| {
            subject == &governance_id.to_string() && *entry_target == tip
        }) {
            real_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(real_ok, "real subject must be recorded with target {tip}");
    // 256 fakes evict the real subject through the real worker path.
    for i in 0..256u32 {
        let mut bytes = vec![0u8; 32];
        bytes[0] = (i & 0xff) as u8;
        bytes[1] = ((i >> 8) & 0xff) as u8;
        bytes[2] = 0xff;
        let fake = ave_common::identity::DigestIdentifier::new(
            ave_common::identity::HashAlgorithm::Blake3,
            bytes,
        )
        .unwrap();
        learner
            .test_note_dead_supervised_round(fake, 1, 1)
            .await
            .unwrap();
    }
    let mut evicted_ok = false;
    let mut evicted_order = Vec::new();
    for _ in 0..100 {
        let (_, entries, order, total) = learner
            .test_dead_round_snapshot("/user/node/distributor")
            .await
            .expect("eviction snapshot must be readable");
        let appearances = entries
            .iter()
            .filter(|(subject, _, _)| subject == &governance_id.to_string())
            .count();
        if total == 256
            && appearances == 0
            && order.len() == 256
            && !order.contains(&governance_id.to_string())
        {
            evicted_order = order.clone();
            evicted_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        evicted_ok,
        "real subject must be evicted with zero appearances and order without it"
    );
    // Evicted below the tip stays fail-closed with markers conserved.
    let below = tip.saturating_sub(1);
    let mut ledger_below = Vec::new();
    for sn in 0..=below {
        ledger_below.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .expect("ledger event must be readable"),
        );
    }
    let markers_before = seed_pending_markers(
        &owner,
        &learner,
        &governance_id,
        1,
        "/user/node/distributor",
        "256 evicted",
    )
    .await;
    ledger_below.retain(|event| event.sn > 1);
    assert!(!ledger_below.is_empty(), "measured suffix must be new");
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger_below,
        true,
        1,
    )
    .await;
    let evicted_decisions = wait_copy_decision(
        &learner,
        &governance_id,
        below,
        1,
        false,
        true,
        false,
        "256 evicted",
    )
    .await;
    assert!(
        evicted_decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == "/user/node/distributor"),
        "evicted decision must run on the global worker, got {evicted_decisions:?}"
    );
    get_subject(&learner, governance_id.clone(), Some(below), true)
        .await
        .expect("applied tip must be readable");
    for _ in 0..30 {
        let stable_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("stable count must be readable");
        assert_eq!(
            stable_count, 0,
            "evicted subject must stay silent, got {stable_count}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let markers_after = learner
        .test_governance_pending_acquisitions(governance_id.clone())
        .await
        .expect("pending markers must stay readable");
    assert_eq!(
        markers_after, markers_before,
        "markers must be conserved without fallback"
    );
    // Real reinsertion through the worker: total stays 256, the real
    // subject returns exactly once at the tail with its target.
    learner
        .test_note_dead_supervised_round(governance_id.clone(), 1, tip)
        .await
        .unwrap();
    let mut reinserted = None;
    for _ in 0..100 {
        let (_, entries, order, total) = learner
            .test_dead_round_snapshot("/user/node/distributor")
            .await
            .expect("reinsert snapshot must be readable");
        let real_entries: Vec<_> = entries
            .iter()
            .filter(|(subject, _, _)| subject == &governance_id.to_string())
            .collect();
        if total == 256
            && order.len() == 256
            && real_entries.len() == 1
            && order.last() == Some(&governance_id.to_string())
            && real_entries[0].1 == 1
            && real_entries[0].2 == tip
        {
            reinserted = Some((entries, order, total));
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (entries, order, total) = reinserted.expect(
        "reinserted subject must appear exactly once at the tail with its target",
    );
    let entries_subjects: BTreeSet<_> = entries
        .iter()
        .map(|(subject, _, _)| subject.clone())
        .collect();
    let order_subjects: BTreeSet<_> = order.iter().cloned().collect();
    assert_eq!(total, 256);
    assert_eq!(entries_subjects.len(), 256, "entries must be unique");
    assert_eq!(order_subjects.len(), 256, "order must be unique");
    assert_eq!(
        entries_subjects, order_subjects,
        "entries and order must contain exactly the same 256 subjects"
    );
    assert_eq!(
        entries
            .iter()
            .filter(|(subject, _, _)| subject == &governance_id.to_string())
            .count(),
        1,
        "the real subject must have exactly one entry"
    );
    assert_eq!(
        order
            .iter()
            .filter(|subject| *subject == &governance_id.to_string())
            .count(),
        1,
        "the real subject must appear once in order"
    );
    assert_eq!(evicted_order.len(), 256);
    let oldest_fake = evicted_order[0].clone();
    let mut expected_order: Vec<_> =
        evicted_order.into_iter().skip(1).collect();
    expected_order.push(governance_id.to_string());
    assert_eq!(
        order, expected_order,
        "reinsertion must evict only the oldest fake and append the real subject"
    );
    assert!(
        !order.contains(&oldest_fake),
        "the displaced fake must leave the bounded window"
    );
    // Only the missing suffix travels now: the evicted batch already
    // landed the prefix, so a full re-inject would be discarded.
    let mut ledger_suffix = Vec::new();
    for sn in (below + 1)..=tip {
        ledger_suffix.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .expect("ledger event must be readable"),
        );
    }
    assert!(!ledger_suffix.is_empty(), "suffix must not be empty");
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger_suffix,
        true,
        1,
    )
    .await;
    let new_decisions = wait_copy_decision(
        &learner,
        &governance_id,
        tip,
        1,
        false,
        false,
        true,
        "256 reinserted",
    )
    .await;
    assert!(
        new_decisions
            .iter()
            .any(|(_, worker, _, _, _)| worker == "/user/node/distributor"),
        "reinserted decision must run on the global worker, got {new_decisions:?}"
    );
    get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .expect("reinserted tip must be readable");
    wait_deferred_count(&learner, governance_id.clone(), 1).await;
    let markers_cleared = learner
        .test_governance_pending_acquisitions(governance_id.clone())
        .await
        .expect("pending markers must be readable");
    assert!(
        markers_cleared.is_empty(),
        "reinserted acquisition must clear pending markers, got {markers_cleared:?}"
    );
    for _ in 0..30 {
        let stable_count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .expect("stable count must be readable");
        assert_eq!(
            stable_count, 1,
            "reinserted subject must acquire once, got {stable_count}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        learner
            .test_active_attempts_len()
            .await
            .expect("active attempts must be readable"),
        0,
        "no copy attempts may survive"
    );
    assert!(
        learner
            .test_list_requesters(governance_id.clone())
            .await
            .expect("requesters must be readable")
            .is_empty(),
        "no requesters may survive"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

#[test(tokio::test)]
async fn gov_copy_dead_round_reinserted_subject_acquires_at_target() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            update_sync: Some(fast_update_sync()),
            is_service: false,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    for name in ["A", "B"] {
        let key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
        emit_fact(
            &owner,
            governance_id.clone(),
            serde_json::json!({"members": {"add": [{"name": name, "key": key}]}}),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    // Known control on a fresh window: the reinserted subject keeps the
    // fallback at its recorded target.
    learner
        .test_note_dead_supervised_round(governance_id.clone(), 1, tip)
        .await
        .unwrap();
    let mut ledger = Vec::new();
    for sn in 0..=tip {
        ledger.push(
            owner
                .test_get_ledger_event(governance_id.clone(), sn)
                .await
                .unwrap(),
        );
    }
    inject_gov_batch(
        &learner,
        &owner_key,
        governance_id.clone(),
        ledger,
        true,
        1,
    )
    .await;
    get_subject(&learner, governance_id.clone(), Some(tip), true)
        .await
        .unwrap();
    wait_deferred_count(&learner, governance_id.clone(), 1).await;
    let control_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .expect("control count must be readable");
    assert_eq!(
        control_count, 1,
        "reinserted subject at target keeps the fallback, got {control_count}"
    );
    let total_after = learner
        .test_dead_round_snapshot("/user/node/distributor")
        .await
        .expect("snapshot after reinsert must be readable")
        .3;
    assert!(
        total_after <= 256,
        "window must never exceed 256 subjects, got {total_after}"
    );
    node_running(&learner).await.unwrap();
    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// Mixed-kind offers pin the subject type: the first selected offer fixes
/// the subject kind and extends the target only over same-kind
/// offers. A higher opposite-kind offer must not inflate the
/// request, and a stale completion between the two targets neither
/// certifies nor acquires. Both pin directions are covered: a
/// tracker update pinned by preference over a higher governance
/// offer, and a governance update pinned while a higher tracker
/// offer sits in the map without covering the next SN.
#[test(tokio::test)]
async fn gov_copy_mixed_kind_offers_pin_subject_type() {
    // Held ledger requests of one node as (receiver, actual,
    // target, round): the round pins which supervised generation
    // emitted each request.
    async fn held_reqs(
        api: &Api,
        subject: &DigestIdentifier,
    ) -> Vec<(PublicKey, Option<u64>, Option<u64>, u64)> {
        api.test_held_outbound()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|m| match m.message {
                ActorMessage::DistributionLedgerReq {
                    actual_sn,
                    target_sn,
                    subject_id,
                    ..
                } if subject_id == *subject => Some((
                    m.info.receiver,
                    actual_sn,
                    target_sn,
                    m.info.version,
                )),
                _ => None,
            })
            .collect()
    }

    // Injects a crafted offer as if `from` had answered the sweep in
    // `round`: the updater only accepts its own witness, so the rogue
    // must name a swept peer.
    async fn inject_offer(
        api: &Api,
        from: &PublicKey,
        subject: &DigestIdentifier,
        witness: &PublicKey,
        round: u64,
        offer: &UpdateWitnessOffer,
    ) {
        let receiver = PublicKey::from_str(api.public_key()).unwrap();
        api.test_inject_inbound(
            NetworkMessage::new(
                ComunicateInfo {
                    request_id: String::new(),
                    version: 0,
                    receiver,
                    receiver_actor: format!(
                        "/user/node/auth/{subject}/{witness}_{round}"
                    ),
                },
                ActorMessage::UpdateOffer {
                    offer: offer.clone(),
                },
            ),
            from,
        )
        .await
        .unwrap();
    }

    // Polls until the learner holds requests for `subject`, then
    // asserts every supervised round requested exactly once, to an
    // expected witness, for the pinned target. Retries repeat the
    // same single request per generation; a duplicate or inflated
    // fetch inside one round fails here.
    async fn assert_pinned_requests(
        api: &Api,
        subject: &DigestIdentifier,
        allowed: &[(&str, PublicKey)],
        actual: Option<u64>,
        target: u64,
    ) -> u64 {
        let mut seen_rounds = BTreeSet::new();
        for _ in 0..300 {
            for (to, req_actual, req_target, round) in
                held_reqs(api, subject).await
            {
                let who = allowed
                    .iter()
                    .find(|(_, key)| *key == to)
                    .map(|(name, _)| *name)
                    .unwrap_or("unexpected");
                assert_eq!(
                    req_target,
                    Some(target),
                    "every round must request the pinned target, got {req_target:?} to {to:?} ({who})"
                );
                assert_eq!(
                    who, "owner",
                    "the request must go to the same-kind witness, got {to:?} ({who})"
                );
                assert_eq!(
                    req_actual, actual,
                    "the request must carry the requester tip"
                );
                seen_rounds.insert(round);
            }
            if !seen_rounds.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!seen_rounds.is_empty(), "the pinned round must request");
        let mut per_round: BTreeMap<u64, usize> = BTreeMap::new();
        for (_, _, _, round) in held_reqs(api, subject).await {
            *per_round.entry(round).or_default() += 1;
        }
        assert!(
            per_round.values().all(|count| *count == 1),
            "every round must emit exactly one request, got {per_round:?}"
        );
        seen_rounds.iter().last().copied().unwrap_or(0)
    }

    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let w1 = nodes[1].api.clone();
    let learner = nodes[2].api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();
    let w1_key = PublicKey::from_str(w1.public_key()).unwrap();
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&w1, &learner]).await;
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [
                {"name": "W1", "key": w1.public_key()},
                {"name": "Learner", "key": learner.public_key()},
            ]},
            "roles": {
                "governance": {"add": {"witness": ["W1", "Learner"]}},
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [{"name": "Owner", "namespace": []}],
                        "validator": [{"name": "Owner", "namespace": []}],
                        "witness": [{"name": "Owner", "namespace": []}],
                        "creator": [{
                            "name": "Owner",
                            "namespace": [],
                            "quantity": "infinity",
                            "witnesses": [
                                {"name": "W1", "viewpoints": ["agua"]},
                                {"name": "Learner", "viewpoints": ["agua"]},
                            ],
                        }],
                        "issuer": [{"name": "Owner", "namespace": []}],
                    },
                }],
            },
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
                "viewpoints": ["agua"],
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
    w1.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&w1, governance_id.clone(), Some(gov_tip), true)
        .await
        .unwrap();

    // No pushes to the learner while the calendar builds: it must
    // start empty so both updates below are genuine pulls with live
    // requests, never pre-seeded state. Dropping the last-event
    // handshake blocks pushes at their trigger, and dropping ledger
    // batches blocks direct pushes; the witness empty-mapping test
    // proves the handshake part. Background version and tracker
    // syncs stay off the learner too, so its tips only move through
    // the driven updates below.
    for api in [&owner, &w1] {
        for message in [
            FaultMessage::DistributionLastEventReq,
            FaultMessage::DistributionLastEventRes,
            FaultMessage::DistributionLedgerRes,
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
    for message in [
        FaultMessage::GovernanceVersionReq,
        FaultMessage::TrackerSyncReq,
    ] {
        learner
            .test_install_fault(FaultRule {
                direction: FaultDirection::Outbound,
                message,
                peer: None,
                remaining: None,
                action: FaultAction::Drop,
            })
            .await
            .unwrap();
    }

    // Tracker subject both witnesses pull; the learner stays empty so
    // both updates below start without a kind hint.
    let (subject_id, _) =
        create_subject(&owner, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    for data in [1, 2, 3] {
        emit_fact_viewpoints(
            &owner,
            subject_id.clone(),
            json!({"ModOne": {"data": data}}),
            BTreeSet::from(["agua".to_string()]),
            true,
        )
        .await
        .unwrap();
    }
    let tip = get_subject(&owner, subject_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    assert_eq!(tip, 3, "three facts plus the create");
    w1.update_subject(subject_id.clone()).await.unwrap();
    get_subject(&w1, subject_id.clone(), Some(tip), true)
        .await
        .unwrap();
    assert!(
        learner.get_subject_state(subject_id.clone()).await.is_err(),
        "the learner starts with no tracker data"
    );
    learner
        .authorize_governance(
            subject_id.clone(),
            AuthWitness::One(PublicKey::from_str(owner.public_key()).unwrap()),
        )
        .await
        .unwrap();

    // The learner's requests stay held so every supervised round
    // parks with a live request to read.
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

    // Direction one: tracker pinned by preference over a higher
    // governance rogue. w1 joins the sweep as a sync peer; its real
    // offer is dropped so its only response is the rogue, while the
    // owner answers with the genuine tracker offer. The rogue lands
    // in milliseconds against the updater's five-second timeout, so
    // the selection below runs with both kinds mapped; w1 could only
    // answer with the rogue.
    learner
        .add_sync_peer(subject_id.clone(), vec![w1_key.clone()])
        .await
        .unwrap();
    for message in [FaultMessage::UpdateOffer, FaultMessage::UpdateNoOffer] {
        w1.test_install_fault(FaultRule {
            direction: FaultDirection::Outbound,
            message,
            peer: None,
            remaining: None,
            action: FaultAction::Drop,
        })
        .await
        .unwrap();
    }
    learner.update_subject(subject_id.clone()).await.unwrap();
    let mut w1_rounds = Vec::new();
    for _ in 0..300 {
        w1_rounds = learner
            .test_update_updater_rounds(subject_id.clone(), w1_key.clone())
            .await
            .unwrap_or_default();
        if !w1_rounds.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !w1_rounds.is_empty(),
        "w1 must be swept for the mixed offers to meet"
    );
    inject_offer(
        &learner,
        &w1_key,
        &subject_id,
        &w1_key,
        *w1_rounds.iter().max().unwrap(),
        &UpdateWitnessOffer {
            kind: UpdateSubjectKind::Governance,
            sn: tip + 10,
            clear_sn: None,
            ranges: Vec::new(),
        },
    )
    .await;
    let round = assert_pinned_requests(
        &learner,
        &subject_id,
        &[("owner", owner_key.clone()), ("w1", w1_key.clone())],
        None,
        tip,
    )
    .await;
    // A stale completion between the two targets certifies nothing:
    // the tip never reached the pinned target. Baseline first: only
    // the Done below may move the count, and it must not.
    // The stored objective must already pin the tracker target, not
    // the rogue governance SN above it: only the request wire is not
    // enough, a removed kind filter could keep the request while
    // inflating the stored target.
    let mut pinned = None;
    for _ in 0..300 {
        if let Some(Some(target)) = learner
            .test_update_pending_target(subject_id.clone())
            .await
            .unwrap()
        {
            pinned = Some(target);
            if target == tip {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        pinned,
        Some(tip),
        "the stored tracker target must pin the tracker tip, not the rogue"
    );
    let base_count = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .unwrap();
    learner
        .test_update_done(subject_id.clone(), tip + 5, round + 1)
        .await
        .unwrap();
    assert!(
        learner.test_update_alive(subject_id.clone()).await.unwrap(),
        "the between-targets completion must not stop the round"
    );
    for _ in 0..30 {
        assert_eq!(
            learner
                .test_deferred_acquisition_count(governance_id.clone())
                .await
                .unwrap(),
            base_count,
            "the between-targets completion must not acquire"
        );
        assert!(
            learner.test_update_alive(subject_id.clone()).await.unwrap(),
            "the between-targets completion must keep the round alive"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Same-generation completion at the selected objective: the
    // tracker stops at its tip. Had the rogue inflated the stored
    // target, this Done below the inflated tip would have to stay
    // alive; stopping here proves the pin.
    learner
        .test_update_done(subject_id.clone(), tip, round)
        .await
        .unwrap();
    for _ in 0..300 {
        if !learner.test_update_alive(subject_id.clone()).await.unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !learner.test_update_alive(subject_id.clone()).await.unwrap(),
        "the same-generation completion at the pinned tip must stop the tracker round"
    );

    // Direction two: governance pinned while a higher tracker rogue
    // sits in the map without covering the next SN. The learner
    // stays behind on purpose: a fresh governance fact moves the tip
    // past its snapshot, so the genuine offer below still counts
    // while the rogue above the tip can never cover the next SN.
    // w1's real offer is dropped so its only response is the rogue.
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
        }),
        true,
    )
    .await
    .unwrap();
    let gov_tip = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap()
        .sn;
    w1.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&w1, governance_id.clone(), Some(gov_tip), true)
        .await
        .unwrap();
    let learner_gov_sn = learner
        .get_subject_state(governance_id.clone())
        .await
        .map(|state| state.sn)
        .ok();
    learner
        .add_sync_peer(governance_id.clone(), vec![w1_key.clone()])
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    let mut w1_rounds = Vec::new();
    for _ in 0..300 {
        w1_rounds = learner
            .test_update_updater_rounds(governance_id.clone(), w1_key.clone())
            .await
            .unwrap_or_default();
        if !w1_rounds.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !w1_rounds.is_empty(),
        "w1 must be swept for the mixed offers to meet"
    );
    inject_offer(
        &learner,
        &w1_key,
        &governance_id,
        &w1_key,
        *w1_rounds.iter().max().unwrap(),
        &UpdateWitnessOffer {
            kind: UpdateSubjectKind::Tracker,
            sn: gov_tip + 10,
            clear_sn: None,
            ranges: vec![TrackerDeliveryRange {
                from_sn: gov_tip + 10,
                to_sn: gov_tip + 10,
                mode: TrackerDeliveryMode::Clear,
            }],
        },
    )
    .await;
    let round = assert_pinned_requests(
        &learner,
        &governance_id,
        &[("owner", owner_key.clone()), ("w1", w1_key.clone())],
        learner_gov_sn,
        gov_tip,
    )
    .await;
    // The stored objective must pin the governance tip, not the rogue
    // tracker SN above it.
    let mut gov_pinned = None;
    for _ in 0..300 {
        if let Some(Some(target)) = learner
            .test_update_pending_target(governance_id.clone())
            .await
            .unwrap()
        {
            gov_pinned = Some(target);
            if target == gov_tip {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        gov_pinned,
        Some(gov_tip),
        "the stored governance target must pin the governance tip, not the rogue"
    );
    // Distinct-generation negative first, with the baseline taken
    // before the injection and liveness reaffirmed at the end: a
    // completion from another generation must neither stop nor
    // acquire.
    let gov_base = learner
        .test_deferred_acquisition_count(governance_id.clone())
        .await
        .unwrap();
    learner
        .test_update_done(governance_id.clone(), gov_tip + 5, round + 1)
        .await
        .unwrap();
    assert!(
        learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "the between-targets completion must not stop the round"
    );
    for _ in 0..30 {
        let count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap();
        let tip = learner
            .get_subject_state(governance_id.clone())
            .await
            .map(|s| s.sn);
        let alive = learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap();
        assert_eq!(
            count, gov_base,
            "the between-targets completion must not acquire (tip={tip:?}, alive={alive})"
        );
        assert!(
            alive,
            "the between-targets completion must keep the round alive"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Same-generation completion at the selected objective: the
    // governance certifies at its tip and runs exactly one deferred
    // acquisition.
    learner
        .test_update_done(governance_id.clone(), gov_tip, round)
        .await
        .unwrap();
    for _ in 0..300 {
        let count = learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap_or(0);
        let alive = learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap_or(true);
        if count == gov_base + 1 && !alive {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        learner
            .test_deferred_acquisition_count(governance_id.clone())
            .await
            .unwrap(),
        gov_base + 1,
        "the same-generation completion at the pinned tip must acquire exactly once"
    );
    assert!(
        !learner
            .test_update_alive(governance_id.clone())
            .await
            .unwrap(),
        "the same-generation completion at the pinned tip must stop the round"
    );

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// A partial governance creation never confirms: a failed step
/// reports its error and drops a fresh child, so the retry resumes
/// instead of accepting an unregistered child. The same holds for a
/// tracker creation retry.
#[test(tokio::test)]
async fn partial_governance_create_is_resumed_not_confirmed() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let learner_key = PublicKey::from_str(learner.public_key()).unwrap();
    // No pushes to the learner from here on: every creation below
    // must go through the explicit Ups, never seeded.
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
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    let genesis = owner
        .test_get_ledger_event(governance_id.clone(), 0)
        .await
        .unwrap();

    // Sink failure first: nothing is confirmed and nothing stays
    // behind to confirm later.
    learner.test_arm_fail_next_sink().await.unwrap();
    let err = learner
        .test_up_subject_with_create(governance_id.clone(), genesis.clone())
        .await
        .expect_err("a failed sink setup must not confirm the creation");
    assert!(
        format!("{err:?}").contains("injected sink setup failure"),
        "the sink fault must surface, got {err:?}"
    );
    assert!(
        !learner
            .test_node_has_subject(governance_id.clone())
            .await
            .unwrap(),
        "no partial governance may be registered in Node"
    );
    assert!(
        !learner
            .test_has_live_subject_actor(governance_id.clone())
            .await,
        "no fresh child may linger after the failed sink setup"
    );

    // Registration failure next: genesis already landed, but the
    // creation still reports its error instead of confirming a
    // missing registration.
    learner.test_arm_fail_next_node_register().await.unwrap();
    let err = learner
        .test_up_subject_with_create(governance_id.clone(), genesis.clone())
        .await
        .expect_err("a failed registration must not confirm the creation");
    assert!(
        format!("{err:?}").contains("injected node registration failure"),
        "the register fault must surface, got {err:?}"
    );
    assert!(
        !learner
            .test_node_has_subject(governance_id.clone())
            .await
            .unwrap(),
        "no partial governance may be registered in Node"
    );
    assert!(
        !learner
            .test_has_live_subject_actor(governance_id.clone())
            .await,
        "no fresh child may linger after the failed registration"
    );

    // Cleanup finishes before the error returns, so the very next
    // attempt never reuses a dying child or needs a timing retry.
    learner
        .test_up_subject_with_create(governance_id.clone(), genesis.clone())
        .await
        .unwrap();
    assert!(
        learner
            .test_node_has_subject(governance_id.clone())
            .await
            .unwrap(),
        "the resumed creation must register in Node, not just externally"
    );
    assert!(
        learner
            .test_has_live_subject_actor(governance_id.clone())
            .await,
        "the resumed creation must run on a live child"
    );
    let state = get_subject(&learner, governance_id.clone(), Some(0), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 0, "the resumed creation lands genesis");

    // Tracker creations resume the same way: a failed sink setup
    // never confirms, and the retry completes. The learner syncs
    // governance to the tip first, so the tracker genesis validates
    // against the schema roles.
    learner.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&learner, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    // The owner needs an explicit creator role first (harness member
    // names are reused when present).
    let gov_state = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap();
    let members = governance_properties(gov_state.properties).members.clone();
    let owner_name = members
        .iter()
        .find_map(|(name, key)| {
            (key.to_string() == owner.public_key()).then(|| name.clone())
        })
        .unwrap_or_else(|| "Holder".to_owned());
    let mut member_adds = vec![];
    if !members
        .values()
        .any(|key| key.to_string() == owner.public_key())
    {
        member_adds.push(json!({"name": "Holder", "key": owner.public_key()}));
    }
    let mut schema_fact = json!({
        "schemas": {"add": [{
            "id": "Example",
            "contract": EXAMPLE_CONTRACT,
            "initial_value": {"one": 0, "two": 0, "three": 0},
        }]},
        "roles": {"schema": [{
            "schema_id": "Example",
            "add": {
                "evaluator": [{"name": "Owner", "namespace": []}],
                "validator": [{"name": "Owner", "namespace": []}],
                "creator": [{
                    "name": owner_name,
                    "namespace": [],
                    "quantity": "infinity",
                    "witnesses": [],
                }],
                "issuer": [{"name": owner_name, "namespace": []}],
            },
        }]},
    });
    if !member_adds.is_empty() {
        schema_fact["members"] = json!({"add": member_adds});
    }
    emit_fact(&owner, governance_id.clone(), schema_fact, true)
        .await
        .unwrap();
    let gov_state = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap();
    let gov_version = governance_properties(gov_state.properties).version;
    assert!(
        gov_version >= 1,
        "the schema/roles fact must apply, got version {gov_version}"
    );
    learner.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&learner, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    let subject_id =
        create_subject(&owner, governance_id.clone(), "Example", "", true)
            .await
            .unwrap()
            .0;
    let tracker_genesis = owner
        .test_get_tracker_ledger(subject_id.clone(), 0)
        .await
        .unwrap()
        .into_iter()
        .find(|event| event.sn == 0)
        .expect("tracker genesis must exist");
    learner.test_arm_fail_next_sink().await.unwrap();
    let err = learner
        .test_up_subject_with_create(
            subject_id.clone(),
            tracker_genesis.clone(),
        )
        .await
        .expect_err(
            "a failed tracker sink setup must not confirm the creation",
        );
    assert!(
        format!("{err:?}").contains("injected sink setup failure"),
        "the sink fault must surface, got {err:?}"
    );
    assert!(
        !learner
            .test_node_has_subject(subject_id.clone())
            .await
            .unwrap(),
        "no partial tracker may be registered in Node"
    );
    assert!(
        !learner
            .test_has_live_subject_actor(subject_id.clone())
            .await,
        "no fresh child may linger after the failed tracker sink setup"
    );

    // Registration failure, tracker side: genesis already landed,
    // but the creation reports its error instead of confirming a
    // missing registration.
    learner.test_arm_fail_next_node_register().await.unwrap();
    let err = learner
        .test_up_subject_with_create(
            subject_id.clone(),
            tracker_genesis.clone(),
        )
        .await
        .expect_err(
            "a failed tracker registration must not confirm the creation",
        );
    assert!(
        format!("{err:?}").contains("injected node registration failure"),
        "the register fault must surface, got {err:?}"
    );
    assert!(
        !learner
            .test_node_has_subject(subject_id.clone())
            .await
            .unwrap(),
        "no partial tracker may be registered in Node"
    );
    assert!(
        !learner
            .test_has_live_subject_actor(subject_id.clone())
            .await,
        "no fresh child may linger after the failed tracker registration"
    );
    learner
        .test_up_subject_with_create(
            subject_id.clone(),
            tracker_genesis.clone(),
        )
        .await
        .unwrap();
    assert!(
        learner
            .test_node_has_subject(subject_id.clone())
            .await
            .unwrap(),
        "the resumed tracker must register in Node, not just externally"
    );
    assert!(
        learner
            .test_has_live_subject_actor(subject_id.clone())
            .await,
        "the resumed tracker must run on a live child"
    );
    get_subject(&learner, subject_id.clone(), Some(0), true)
        .await
        .unwrap();

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// A tracker `Up` without genesis that fails its one-shot sink setup
/// leaves its fresh child alive without registering: the next `Up`
/// with genesis finds `Exists` and resumes through `is_new == false`,
/// never stopping the preexisting actor.
#[test(tokio::test)]
async fn partial_tracker_preexisting_child_is_not_stopped() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let gov_genesis = owner
        .test_get_ledger_event(governance_id.clone(), 0)
        .await
        .unwrap();
    learner
        .test_up_subject_with_create(governance_id.clone(), gov_genesis)
        .await
        .unwrap();
    get_subject(&learner, governance_id.clone(), Some(0), true)
        .await
        .unwrap();
    // Learner member first so later syncs have a witness path, exactly
    // like the resume test this preexisting case extends.
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Learner", "key": learner.public_key()}]},
            "roles": {"governance": {"add": {"witness": ["Learner"]}}},
        }),
        true,
    )
    .await
    .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&learner, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    // Minimal schema role so the tracker genesis validates.
    let gov_state = get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap();
    let members = governance_properties(gov_state.properties).members.clone();
    let owner_name = members
        .iter()
        .find_map(|(name, key)| {
            (key.to_string() == owner.public_key()).then(|| name.clone())
        })
        .unwrap_or_else(|| "Holder".to_owned());
    let mut member_adds = vec![];
    if !members
        .values()
        .any(|key| key.to_string() == owner.public_key())
    {
        member_adds.push(json!({"name": "Holder", "key": owner.public_key()}));
    }
    let mut schema_fact = json!({
        "schemas": {"add": [{
            "id": "Example",
            "contract": EXAMPLE_CONTRACT,
            "initial_value": {"one": 0, "two": 0, "three": 0},
        }]},
        "roles": {"schema": [{
            "schema_id": "Example",
            "add": {
                "evaluator": [{"name": "Owner", "namespace": []}],
                "validator": [{"name": "Owner", "namespace": []}],
                "creator": [{
                    "name": owner_name,
                    "namespace": [],
                    "quantity": "infinity",
                    "witnesses": [],
                }],
                "issuer": [{"name": owner_name, "namespace": []}],
            },
        }]},
    });
    if !member_adds.is_empty() {
        schema_fact["members"] = json!({"add": member_adds});
    }
    emit_fact(&owner, governance_id.clone(), schema_fact, true)
        .await
        .unwrap();
    learner.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&learner, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    let subject_id =
        create_subject(&owner, governance_id.clone(), "Example", "", true)
            .await
            .unwrap()
            .0;
    let tracker_genesis = owner
        .test_get_tracker_ledger(subject_id.clone(), 0)
        .await
        .unwrap()
        .into_iter()
        .find(|event| event.sn == 0)
        .expect("tracker genesis must exist");

    // Clean creation first so a correctly initialized child exists.
    learner
        .test_up_subject_with_create(
            subject_id.clone(),
            tracker_genesis.clone(),
        )
        .await
        .unwrap();
    assert!(
        learner
            .test_node_has_subject(subject_id.clone())
            .await
            .unwrap(),
    );
    assert!(
        learner
            .test_has_live_subject_actor(subject_id.clone())
            .await,
    );

    // Evict only the manager entry, keeping the correctly initialized
    // child alive: the next creation must take `is_new == false`.
    // This precreate is equivalent to the genesis-less `Up` cut and
    // keeps the resume deterministic.
    learner
        .test_evict_subject_manager_entry(subject_id.clone())
        .await
        .unwrap();
    learner.test_arm_fail_next_sink().await.unwrap();
    let err = learner
        .test_up_subject_with_create(
            subject_id.clone(),
            tracker_genesis.clone(),
        )
        .await
        .expect_err("a failed resume must not confirm the creation");
    assert!(
        format!("{err:?}").contains("injected sink setup failure"),
        "the sink fault must surface, got {err:?}"
    );
    assert!(
        learner
            .test_has_live_subject_actor(subject_id.clone())
            .await,
        "the preexisting child must survive its own resume failure"
    );

    // Registration failure on the same preexisting child: same
    // survival requirement.
    learner
        .test_evict_subject_manager_entry(subject_id.clone())
        .await
        .unwrap();
    learner.test_arm_fail_next_node_register().await.unwrap();
    let err = learner
        .test_up_subject_with_create(
            subject_id.clone(),
            tracker_genesis.clone(),
        )
        .await
        .expect_err("a failed resume must not confirm the creation");
    assert!(
        format!("{err:?}").contains("injected node registration failure"),
        "the register fault must surface, got {err:?}"
    );
    assert!(
        learner
            .test_has_live_subject_actor(subject_id.clone())
            .await,
        "the preexisting child must survive a registration failure"
    );

    // Unarmed retry resumes the same preexisting child for real.
    learner
        .test_up_subject_with_create(
            subject_id.clone(),
            tracker_genesis.clone(),
        )
        .await
        .unwrap();
    assert!(
        learner
            .test_node_has_subject(subject_id.clone())
            .await
            .unwrap(),
        "the resumed tracker must register in Node"
    );
    assert!(
        learner
            .test_has_live_subject_actor(subject_id.clone())
            .await,
        "the resumed tracker must run on the preexisting child"
    );
    get_subject(&learner, subject_id.clone(), Some(0), true)
        .await
        .unwrap();

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}

/// A governance child that outlives its Node registration resumes
/// through `is_new == false`: the fast path fails on the missing
/// registration, `create_child` returns `Exists`, and armed
/// sink/registration failures must leave the preexisting actor alive.
#[test(tokio::test)]
async fn partial_governance_preexisting_child_is_not_stopped() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let learner = nodes[1].api.clone();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&learner]).await;
    let genesis = owner
        .test_get_ledger_event(governance_id.clone(), 0)
        .await
        .unwrap();
    // Clean creation first so a live child exists.
    learner
        .test_up_subject_with_create(governance_id.clone(), genesis.clone())
        .await
        .unwrap();
    assert!(
        learner
            .test_node_has_subject(governance_id.clone())
            .await
            .unwrap(),
    );
    assert!(
        learner
            .test_has_live_subject_actor(governance_id.clone())
            .await,
    );

    // Drop only the manager and Node entries, keeping the child alive:
    // the next creation must take the preexisting-child path.
    learner
        .test_evict_subject_manager_entry(governance_id.clone())
        .await
        .unwrap();
    learner
        .test_delete_node_subject(governance_id.clone())
        .await
        .unwrap();
    assert!(
        !learner
            .test_node_has_subject(governance_id.clone())
            .await
            .unwrap(),
        "the Node entry must be gone while the child stays alive"
    );
    assert!(
        learner
            .test_has_live_subject_actor(governance_id.clone())
            .await,
        "eviction must not stop the preexisting child"
    );

    // Armed sink failure on the resume: `is_new == false`, so the
    // preexisting child must survive.
    learner.test_arm_fail_next_sink().await.unwrap();
    let err = learner
        .test_up_subject_with_create(governance_id.clone(), genesis.clone())
        .await
        .expect_err("a failed resume must not confirm the creation");
    assert!(
        format!("{err:?}").contains("injected sink setup failure"),
        "the sink fault must surface, got {err:?}"
    );
    assert!(
        learner
            .test_has_live_subject_actor(governance_id.clone())
            .await,
        "the preexisting governance must survive its own resume failure"
    );

    // Armed registration failure: same survival requirement.
    learner
        .test_evict_subject_manager_entry(governance_id.clone())
        .await
        .unwrap();
    learner.test_arm_fail_next_node_register().await.unwrap();
    let err = learner
        .test_up_subject_with_create(governance_id.clone(), genesis.clone())
        .await
        .expect_err("a failed resume must not confirm the creation");
    assert!(
        format!("{err:?}").contains("injected node registration failure"),
        "the register fault must surface, got {err:?}"
    );
    assert!(
        learner
            .test_has_live_subject_actor(governance_id.clone())
            .await,
        "the preexisting governance must survive a registration failure"
    );

    // Unarmed retry resumes for real on the same child.
    learner
        .test_evict_subject_manager_entry(governance_id.clone())
        .await
        .unwrap();
    learner
        .test_up_subject_with_create(governance_id.clone(), genesis.clone())
        .await
        .unwrap();
    assert!(
        learner
            .test_node_has_subject(governance_id.clone())
            .await
            .unwrap(),
        "the resumed governance must register in Node"
    );
    assert!(
        learner
            .test_has_live_subject_actor(governance_id.clone())
            .await,
        "the resumed governance must run on the preexisting child"
    );
    get_subject(&learner, governance_id.clone(), Some(0), true)
        .await
        .unwrap();

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
}
