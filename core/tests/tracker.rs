use std::{
    collections::BTreeSet,
    str::FromStr,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

mod common;

use ave_common::{
    ValueWrapper,
    bridge::request::SinkEventsQuery,
    identity::{
        DigestIdentifier, KeyPair, PublicKey,
        keys::{DSA, Ed25519Signer},
    },
    request::{ConfirmRequest, EventRequest, FactRequest},
    response::RequestState,
    sink::DataToSinkEvent,
};
use ave_core::auth::AuthWitness;
use ave_core::helpers::network::{
    ActorMessage, NetworkMessage,
    test_faults::{FaultAction, FaultDirection, FaultMessage, FaultRule},
};
use ave_network::{ComunicateInfo, NodeType, RoutingNode};
use common::{
    EXAMPLE_CONTRACT, assert_tracker_fact_opaque,
    create_and_authorize_governance, create_nodes_and_connections,
    create_subject, emit_confirm, emit_eol, emit_fact, emit_fact_viewpoints,
    emit_reject, emit_transfer, get_events, get_subject, governance_properties,
};
use futures::future::join_all;
use serde_json::json;
use test_log::test;

use crate::common::sink_setup::example_schema_governance_fact;
use crate::common::sink_setup::governance_with_viewpoints_fact;
use crate::common::sink_setup::{
    assert_sink_lagging, deduplicate_events_by_sn, example_sink_config,
    wait_for_sink_blocked,
};
use crate::common::test_sink::{ResponseMode, TestSink};
use crate::common::{
    CreateNodeConfig, CreateNodesAndConnectionsConfig, NodeData, PORT_COUNTER,
    create_node, emit_fact_signed, get_abort_request, node_running,
    wait_request, wait_request_state,
};

#[test(tokio::test)]
// distribución manual.
async fn manual_distribution() {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = nodes[0].api.clone();
    let creator_1 = nodes[1].api.clone();
    let creator_2 = nodes[2].api.clone();
    let witness = nodes[3].api.clone();

    let governance_id = create_and_authorize_governance(
        &owner_governance,
        vec![&creator_1, &creator_2, &witness],
    )
    .await;

    // add node bootstrap and ephemeral to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": creator_1.public_key()
                },
                {
                    "name": "AveNode3",
                    "key": creator_2.public_key()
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
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ],
                            "creator": [
                                {
                                    "name": "AveNode2",
                                    "namespace": [],
                                    "quantity": "infinity"
                                },
                                {
                                    "name": "AveNode3",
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

    let _state = get_subject(&creator_1, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    let _state = get_subject(&creator_2, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    let (subject_id, ..) =
        create_subject(&creator_1, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    let _request_id =
        emit_fact(&creator_1, subject_id.clone(), json.clone(), false)
            .await
            .unwrap();

    let _state = get_subject(&creator_1, subject_id.clone(), Some(1), true)
        .await
        .unwrap();

    let _state =
        get_subject(&owner_governance, subject_id.clone(), Some(1), true)
            .await
            .unwrap();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode4",
                    "key": witness.public_key()
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "witness": [
                        "AveNode4"
                    ]
                }
            },
            "schema":
                [
                {
                    "schema_id": "Example",
                        "add": {
                            "witness": [
                                {
                                    "name": "AveNode4",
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

    let _state = get_subject(&creator_1, governance_id.clone(), Some(2), true)
        .await
        .unwrap();

    let _state = get_subject(&creator_2, governance_id.clone(), Some(2), true)
        .await
        .unwrap();

    let _state = get_subject(&witness, governance_id.clone(), Some(2), true)
        .await
        .unwrap();

    assert!(witness.get_subject_state(subject_id.clone()).await.is_err());

    creator_1
        .manual_distribution(subject_id.clone())
        .await
        .unwrap();

    let _state = get_subject(&witness, subject_id.clone(), Some(1), true)
        .await
        .unwrap();

    nodes[3].token.cancel();
    join_all(nodes[3].handler.iter_mut()).await;

    emit_transfer(
        &creator_1,
        subject_id.clone(),
        PublicKey::from_str(creator_2.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();
    let _state = get_subject(&creator_2, subject_id.clone(), Some(2), true)
        .await
        .unwrap();

    let _state =
        get_subject(&owner_governance, subject_id.clone(), Some(2), true)
            .await
            .unwrap();

    emit_reject(&creator_2, subject_id.clone(), true)
        .await
        .unwrap();

    let _state =
        get_subject(&owner_governance, subject_id.clone(), Some(3), true)
            .await
            .unwrap();

    let _state = get_subject(&creator_1, subject_id.clone(), Some(3), true)
        .await
        .unwrap();

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner_governance.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (node_other_witness, _dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address,
        peers,
        ..Default::default()
    })
    .await;

    let new_other_witness = node_other_witness.api.clone();
    node_running(&new_other_witness).await.unwrap();

    assert!(
        new_other_witness
            .get_subject_state(governance_id.clone())
            .await
            .is_err()
    );

    new_other_witness
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode5",
                    "key": new_other_witness.public_key()
                }
            ]
        },
        "roles": {
            "governance": {
                "add": {
                    "witness": [
                        "AveNode5"
                    ]
                }
            },
            "schema":
                [
                {
                    "schema_id": "Example",
                        "add": {
                            "witness": [
                                {
                                    "name": "AveNode5",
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

    new_other_witness
        .update_subject(governance_id.clone())
        .await
        .unwrap();

    let _state =
        get_subject(&new_other_witness, governance_id.clone(), Some(3), true)
            .await
            .unwrap();

    assert!(
        new_other_witness
            .get_subject_state(subject_id.clone())
            .await
            .is_err()
    );

    creator_2
        .manual_distribution(subject_id.clone())
        .await
        .unwrap();

    let _state =
        get_subject(&new_other_witness, subject_id.clone(), Some(3), true)
            .await
            .unwrap();
}

#[test(tokio::test)]
// Compilamos un contrato bajamos y subimos
async fn test_up_down_compiler() {
    let (mut nodes, dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = nodes[0].api.clone();

    let governance_id =
        create_and_authorize_governance(&owner_governance, vec![]).await;

    // add member to governance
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
            "schema": [
                {
                    "schema_id": "Example",
                        "add": {
                            "validator": [
                                {
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ],
                            "evaluator": [
                                {
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ],
                            "creator": [
                                {
                                    "name": "Owner",
                                    "namespace": [],
                                    "quantity": 1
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
        },
    });

    emit_fact(&owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    nodes[0].token.cancel();
    join_all(nodes[0].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![];

    let (node_new_node2, _dirs) = create_node(CreateNodeConfig {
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
    let new_owner = node_new_node2.api.clone();
    node_running(&new_owner).await.unwrap();

    // create subject
    let (subject_id, ..) =
        create_subject(&new_owner, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    let _request_id =
        emit_fact(&new_owner, subject_id.clone(), json.clone(), false)
            .await
            .unwrap();

    let _state = get_subject(&new_owner, subject_id.clone(), Some(1), true)
        .await
        .unwrap();
}

#[test(tokio::test)]
// El issuer es any
async fn test_issuer_any() {
    //  Ephemeral -> Bootstrap ≤- Addressable
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = &nodes[0].api;
    let emit_events = &nodes[1].api;

    let governance_id =
        create_and_authorize_governance(owner_governance, vec![emit_events])
            .await;

    // add node bootstrap and ephemeral to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": emit_events.public_key()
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
                                    "quantity": 1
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

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id_1, ..) =
        create_subject(emit_events, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    let issuer_keys = KeyPair::Ed25519(Ed25519Signer::generate().unwrap());

    emit_fact_signed(
        emit_events,
        &issuer_keys,
        subject_id_1.clone(),
        json,
        true,
    )
    .await
    .unwrap();

    let state = get_subject(emit_events, subject_id_1.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    let state =
        get_subject(owner_governance, subject_id_1.clone(), Some(1), true)
            .await
            .unwrap();

    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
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
// Testear limitaciones en la creación de sujetos INFINITY - QUANTITY
async fn test_limits_in_subjects() {
    //  Ephemeral -> Bootstrap ≤- Addressable
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = &nodes[0].api;
    let emit_events = &nodes[1].api;

    let governance_id =
        create_and_authorize_governance(owner_governance, vec![emit_events])
            .await;

    // add node bootstrap and ephemeral to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": emit_events.public_key()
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
                                    "quantity": 1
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

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id_1, ..) =
        create_subject(emit_events, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });
    emit_fact(emit_events, subject_id_1.clone(), json, true)
        .await
        .unwrap();

    // create other subject and error
    let subject_id_error = create_subject(
        emit_events,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await;
    assert!(subject_id_error.is_err());

    // modify the governance to allow more subjects
    let json = json!({
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",

                        "change": {
                            "creator": [
                                {
                                    "actual_name": "AveNode2",
                                    "actual_namespace": [],
                                    "new_quantity": "infinity"
                                }
                            ]
                        }

                }
            ]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create other subject
    let (subject_id_2, ..) =
        create_subject(emit_events, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // now we have two subjects, modify the governance to allow only one
    let json = json!({
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",

                        "change": {
                            "creator": [
                                {
                                    "actual_name": "AveNode2",
                                    "actual_namespace": [],
                                    "new_quantity": 1
                                }
                            ]
                        }

                }
            ]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let subject_id_error = create_subject(
        emit_events,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await;
    assert!(subject_id_error.is_err());

    let json = json!({
        "ModOne": {
            "data": 200,
        }
    });
    emit_fact(emit_events, subject_id_2.clone(), json, true)
        .await
        .unwrap();

    let state = get_subject(emit_events, subject_id_1.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    let state = get_subject(owner_governance, subject_id_1.clone(), None, true)
        .await
        .unwrap();

    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    let state = get_subject(emit_events, subject_id_2.clone(), None, true)
        .await
        .unwrap();

    assert_eq!(state.subject_id, subject_id_2.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 2);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 200, "three": 0, "two": 0
        })
    );

    let state = get_subject(owner_governance, subject_id_2.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id_2.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 2);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 200, "three": 0, "two": 0
        })
    );
}

#[test(tokio::test)]
// Testear los esppacios de nombre
async fn test_namespace_in_role_1() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0], vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let evaluator = &nodes[0].api;
    let owner_governance = &nodes[1].api;
    let emit_events = &nodes[2].api;
    let witness_schema = &nodes[3].api;
    let witness_not_schema = &nodes[4].api;

    let governance_id = create_and_authorize_governance(
        owner_governance,
        vec![evaluator, emit_events, witness_schema, witness_not_schema],
    )
    .await;

    // Tiene sentido que el las politicas del schema se ponga el rol de aprovador???
    let json = json!({
        "roles": {
            "governance": {
                "add": {
                    "witness": [
                        "AveNode2", "AveNode3", "AveNode4", "AveNode5"
                    ]
                }
            },
            "tracker_schemas": {
                "add": {
                    "evaluator": [
                        {
                            "name": "AveNode3",
                            "namespace": ["Spain"]
                        }
                    ],
                    "witness": [
                        {
                            "name": "AveNode4",
                            "namespace": ["Spain"]
                        },
                        {
                            "name": "AveNode5",
                            "namespace": ["Other"]
                        }
                    ],
                    "issuer": [
                        {
                            "name": "AveNode2",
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
                                }
                            ],
                            "creator": [
                                {
                                    "name": "AveNode2",
                                    "namespace": ["Spain"],
                                    "quantity": 1
                                }
                            ]
                        }

                }
            ]
        },
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": emit_events.public_key()
                },
                {
                    "name": "AveNode3",
                    "key": evaluator.public_key()
                },
                {
                    "name": "AveNode4",
                    "key": witness_schema.public_key()
                },
                {
                    "name": "AveNode5",
                    "key": witness_not_schema.public_key()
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
        "policies": {
            "schema": [
                {
                    "schema_id": "Example",
                        "change": {
                            "evaluate": {
                                "fixed": 10
                            },
                            "validate": {
                                "fixed": 10
                            }
                        }

                }
            ]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let subject_id = create_subject(
        emit_events,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await;
    assert!(subject_id.is_err());

    let subject_id = create_subject(
        emit_events,
        governance_id.clone(),
        "Example",
        "Other",
        false,
    )
    .await;
    assert!(subject_id.is_err());

    let (subject_id, ..) = create_subject(
        emit_events,
        governance_id.clone(),
        "Example",
        "Spain",
        true,
    )
    .await
    .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });
    emit_fact(emit_events, subject_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, subject_id.clone(), Some(1), true)
            .await
            .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "Spain");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    let state = get_subject(emit_events, subject_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "Spain");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    let state = get_subject(witness_schema, subject_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "Spain");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    assert!(
        witness_not_schema
            .get_subject_state(subject_id.clone())
            .await
            .is_err()
    );
}

#[test(tokio::test)]
// Testear los esppacios de nombre
async fn test_namespace_in_role_2() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0], vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let evaluator = &nodes[0].api;
    let owner_governance = &nodes[1].api;
    let emit_events = &nodes[2].api;
    let witness_schema = &nodes[3].api;
    let witness_not_schema = &nodes[4].api;

    let governance_id = create_and_authorize_governance(
        owner_governance,
        vec![evaluator, emit_events, witness_schema, witness_not_schema],
    )
    .await;

    let json = json!({
        "roles": {
            "governance": {
                "add": {
                    "witness": [
                        "AveNode2", "AveNode3", "AveNode4", "AveNode5"
                    ]
                }
            },
            "tracker_schemas": {
                "add": {
                    "evaluator": [
                        {
                            "name": "AveNode3",
                            "namespace": ["Spain"]
                        }
                    ],
                    "witness": [
                        {
                            "name": "AveNode4",
                            "namespace": ["Spain", "Canary"]
                        },
                        {
                            "name": "AveNode5",
                            "namespace": ["Spain", "Canary", "Gran Canaria"]
                        }
                    ],
                    "issuer": [
                        {
                            "name": "AveNode2",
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
                                }
                            ],
                            "creator": [
                                {
                                    "name": "AveNode2",
                                    "namespace": ["Spain", "Canary", "Tenerife"],
                                    "quantity": 1
                                }
                            ]
                        }

                }
            ]
        },
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": emit_events.public_key()
                },
                {
                    "name": "AveNode3",
                    "key": evaluator.public_key()
                },
                {
                    "name": "AveNode4",
                    "key": witness_schema.public_key()
                },
                {
                    "name": "AveNode5",
                    "key": witness_not_schema.public_key()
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
        "policies": {
            "schema": [
                {
                    "schema_id": "Example",

                        "change": {
                            "evaluate": {
                                "fixed": 10
                            },
                            "validate": {
                                "fixed": 10
                            }
                        }

                }
            ]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let subject_id = create_subject(
        emit_events,
        governance_id.clone(),
        "Example",
        "Spain",
        false,
    )
    .await;
    assert!(subject_id.is_err());

    let subject_id = create_subject(
        emit_events,
        governance_id.clone(),
        "Example",
        "Spain.Canary",
        false,
    )
    .await;
    assert!(subject_id.is_err());

    // create subject in namespace
    let (subject_id, ..) = create_subject(
        emit_events,
        governance_id.clone(),
        "Example",
        "Spain.Canary.Tenerife",
        true,
    )
    .await
    .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });
    emit_fact(emit_events, subject_id.clone(), json, true)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, subject_id.clone(), Some(1), true)
            .await
            .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "Spain.Canary.Tenerife");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    let state = get_subject(emit_events, subject_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "Spain.Canary.Tenerife");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    let state = get_subject(witness_schema, subject_id.clone(), Some(1), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "Spain.Canary.Tenerife");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, emit_events.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, emit_events.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    assert!(
        witness_not_schema
            .get_subject_state(subject_id.clone())
            .await
            .is_err()
    );
}

#[test(tokio::test)]
// Testear la transferencia de sujeto
async fn test_subject_transfer_event_1() {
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
                        "AveNode1"
                    ]
                }
            },
            "tracker_schemas": {
                "add": {
                    "issuer": [
                        {
                            "name": "AveNode1",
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
                                }
                            ],
                            "creator": [
                                {
                                    "name": "AveNode1",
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
        },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        true,
    )
    .await
    .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(owner_governance, subject_id.clone(), json.clone(), true)
        .await
        .unwrap();

    // autorizar para recibir copias del nuevo sujeto
    future_owner
        .authorize_governance(
            subject_id.clone(),
            AuthWitness::One(
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();

    // transfer subject
    emit_transfer(
        owner_governance,
        subject_id.clone(),
        PublicKey::from_str(future_owner.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();

    future_owner
        .update_subject(subject_id.clone())
        .await
        .unwrap();

    let _ = get_subject(future_owner, subject_id.clone(), None, true)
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
    assert_eq!(transfer_data[0].subject_id, subject_id);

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
    assert_eq!(transfer_data[0].subject_id, subject_id);

    emit_confirm(future_owner, subject_id.clone(), None, true)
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

    assert!(
        emit_fact(owner_governance, subject_id.clone(), json.clone(), false)
            .await
            .is_err()
    );

    let json = json!({
        "ModOne": {
            "data": 150,
        }
    });
    emit_fact(future_owner, subject_id.clone(), json.clone(), true)
        .await
        .unwrap();

    let state = get_subject(future_owner, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, future_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 4);
    assert_eq!(
        state.properties,
        json!({
            "one": 150, "three": 0, "two": 0
        })
    );

    let state = get_subject(owner_governance, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, future_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 4);
    assert_eq!(
        state.properties,
        json!({
            "one": 150, "three": 0, "two": 0
        })
    );
}

#[test(tokio::test)]
// Testear la transferencia de sujeto, entre dos nodos que no son el owner de la gobernanza
async fn test_subject_transfer_event_2() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = &nodes[0].api;
    let future_owner = &nodes[1].api;
    let old_owner = &nodes[2].api;

    let governance_id = create_and_authorize_governance(
        owner_governance,
        vec![future_owner, old_owner],
    )
    .await;

    // add member to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": future_owner.public_key()
                },
                {
                    "name": "AveNode2",
                    "key": old_owner.public_key()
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
                        "AveNode1", "AveNode2"
                    ]
                }
            },
            "tracker_schemas": {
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
                    "issuer": [
                        {
                            "name": "AveNode1",
                            "namespace": []
                        },
                        {
                            "name": "AveNode2",
                            "namespace": []
                        }
                    ]
                }
            },
            "schema": [
                {
                    "schema_id": "Example",

                        "add": {
                            "creator": [
                                {
                                    "name": "AveNode1",
                                    "namespace": [],
                                    "quantity": 1
                                },
                                {
                                    "name": "AveNode2",
                                    "namespace": [],
                                    "quantity": 1
                                }
                            ]
                        }

                }
            ]
        },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id, ..) =
        create_subject(old_owner, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(old_owner, subject_id.clone(), json.clone(), true)
        .await
        .unwrap();

    // autorizar para recibir copias del nuevo sujeto
    future_owner
        .authorize_governance(
            subject_id.clone(),
            AuthWitness::One(
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();

    // transfer subject
    emit_transfer(
        old_owner,
        subject_id.clone(),
        PublicKey::from_str(future_owner.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();

    future_owner
        .update_subject(subject_id.clone())
        .await
        .unwrap();
    let _ = get_subject(future_owner, subject_id.clone(), None, true)
        .await
        .unwrap();

    let transfer_data = owner_governance
        .get_pending_transfers(1000, 0)
        .await
        .unwrap();
    assert_eq!(
        transfer_data[0].actual_owner.to_string(),
        old_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].new_owner.to_string(),
        future_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].subject_id.to_string(),
        subject_id.to_string()
    );

    let transfer_data = old_owner.get_pending_transfers(1000, 0).await.unwrap();
    assert_eq!(
        transfer_data[0].actual_owner.to_string(),
        old_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].new_owner.to_string(),
        future_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].subject_id.to_string(),
        subject_id.to_string()
    );

    let transfer_data =
        future_owner.get_pending_transfers(1000, 0).await.unwrap();
    assert_eq!(
        transfer_data[0].actual_owner.to_string(),
        old_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].new_owner.to_string(),
        future_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].subject_id.to_string(),
        subject_id.to_string()
    );

    old_owner
        .authorize_governance(
            subject_id.clone(),
            AuthWitness::One(
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();

    emit_confirm(future_owner, subject_id.clone(), None, true)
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

    let transfer_data = old_owner.get_pending_transfers(1000, 0).await.unwrap();
    assert!(transfer_data.is_empty());

    let _state = get_subject(old_owner, subject_id.clone(), Some(3), true)
        .await
        .unwrap();

    let (subject_id_2, ..) =
        create_subject(old_owner, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    assert!(
        emit_fact(old_owner, subject_id.clone(), json.clone(), false)
            .await
            .is_err()
    );

    let json = json!({
        "ModOne": {
            "data": 150,
        }
    });
    emit_fact(future_owner, subject_id.clone(), json.clone(), true)
        .await
        .unwrap();

    emit_fact(old_owner, subject_id_2.clone(), json.clone(), true)
        .await
        .unwrap();

    let state = get_subject(future_owner, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, future_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, old_owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 4);
    assert_eq!(
        state.properties,
        json!({
            "one": 150, "three": 0, "two": 0
        })
    );

    let state = get_subject(owner_governance, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, future_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, old_owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 4);
    assert_eq!(
        state.properties,
        json!({
            "one": 150, "three": 0, "two": 0
        })
    );

    let state = get_subject(old_owner, subject_id_2.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id_2.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, old_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, old_owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 150, "three": 0, "two": 0
        })
    );

    let state = get_subject(owner_governance, subject_id_2.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id_2.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, old_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, old_owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 150, "three": 0, "two": 0
        })
    );
}

#[test(tokio::test)]
// Testear la transferencia de sujeto, entre dos nodos que no son el owner de la gobernanza
// Pero el nuevo owner ya tiene el límite y tiene que hacer reject y el otro recupera el sujeto.
async fn test_subject_transfer_event_3() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = &nodes[0].api;
    let future_owner = &nodes[1].api;
    let old_owner = &nodes[2].api;

    let governance_id = create_and_authorize_governance(
        owner_governance,
        vec![future_owner, old_owner],
    )
    .await;

    // add member to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": future_owner.public_key()
                },
                {
                    "name": "AveNode2",
                    "key": old_owner.public_key()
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
                        "AveNode1", "AveNode2"
                    ]
                }
            },
            "tracker_schemas": {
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
                    "issuer": [
                        {
                            "name": "AveNode1",
                            "namespace": []
                        },
                        {
                            "name": "AveNode2",
                            "namespace": []
                        }
                    ]
                }
            },
            "schema": [
                {
                    "schema_id": "Example",

                        "add": {
                            "creator": [
                                {
                                    "name": "AveNode1",
                                    "namespace": [],
                                    "quantity": 1
                                },
                                {
                                    "name": "AveNode2",
                                    "namespace": [],
                                    "quantity": 1
                                }
                            ]
                        }

                }
            ]
        },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id_1, ..) =
        create_subject(old_owner, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    let _subject_id_2 = create_subject(
        future_owner,
        governance_id.clone(),
        "Example",
        "",
        true,
    )
    .await
    .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(old_owner, subject_id_1.clone(), json.clone(), true)
        .await
        .unwrap();

    // autorizar para recibir copias del nuevo sujeto
    future_owner
        .authorize_governance(
            subject_id_1.clone(),
            AuthWitness::One(
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();

    // transfer subject
    emit_transfer(
        old_owner,
        subject_id_1.clone(),
        PublicKey::from_str(future_owner.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();

    future_owner
        .update_subject(subject_id_1.clone())
        .await
        .unwrap();
    let _ = get_subject(future_owner, subject_id_1.clone(), None, true)
        .await
        .unwrap();

    let transfer_data = owner_governance
        .get_pending_transfers(1000, 0)
        .await
        .unwrap();
    assert_eq!(
        transfer_data[0].actual_owner.to_string(),
        old_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].new_owner.to_string(),
        future_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].subject_id.to_string(),
        subject_id_1.to_string()
    );

    let transfer_data = old_owner.get_pending_transfers(1000, 0).await.unwrap();
    assert_eq!(
        transfer_data[0].actual_owner.to_string(),
        old_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].new_owner.to_string(),
        future_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].subject_id.to_string(),
        subject_id_1.to_string()
    );

    let transfer_data =
        future_owner.get_pending_transfers(1000, 0).await.unwrap();
    assert_eq!(
        transfer_data[0].actual_owner.to_string(),
        old_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].new_owner.to_string(),
        future_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].subject_id.to_string(),
        subject_id_1.to_string()
    );

    let request = EventRequest::Confirm(ConfirmRequest {
        subject_id: subject_id_1.clone(),
        name_old_owner: None,
    });
    assert!(future_owner.own_request(request).await.is_err());

    // El owner no sabe que la transferencia se ha acceptado.
    assert!(
        create_subject(old_owner, governance_id.clone(), "Example", "", false)
            .await
            .is_err()
    );

    let transfer_data = owner_governance
        .get_pending_transfers(1000, 0)
        .await
        .unwrap();
    assert_eq!(
        transfer_data[0].actual_owner.to_string(),
        old_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].new_owner.to_string(),
        future_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].subject_id.to_string(),
        subject_id_1.to_string()
    );

    let transfer_data = old_owner.get_pending_transfers(1000, 0).await.unwrap();
    assert_eq!(
        transfer_data[0].actual_owner.to_string(),
        old_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].new_owner.to_string(),
        future_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].subject_id.to_string(),
        subject_id_1.to_string()
    );

    let transfer_data =
        future_owner.get_pending_transfers(1000, 0).await.unwrap();
    assert_eq!(
        transfer_data[0].actual_owner.to_string(),
        old_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].new_owner.to_string(),
        future_owner.public_key()
    );
    assert_eq!(
        transfer_data[0].subject_id.to_string(),
        subject_id_1.to_string()
    );

    emit_reject(future_owner, subject_id_1.clone(), true)
        .await
        .unwrap();

    old_owner
        .authorize_governance(
            subject_id_1.clone(),
            AuthWitness::One(
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();

    old_owner
        .update_subject(subject_id_1.clone())
        .await
        .unwrap();

    let _ = get_subject(old_owner, subject_id_1.clone(), Some(3), true)
        .await
        .unwrap();

    let transfer_data = old_owner.get_pending_transfers(1000, 0).await.unwrap();
    assert!(transfer_data.is_empty());

    let transfer_data =
        future_owner.get_pending_transfers(1000, 0).await.unwrap();
    assert!(transfer_data.is_empty());

    let transfer_data = owner_governance
        .get_pending_transfers(1000, 0)
        .await
        .unwrap();
    assert!(transfer_data.is_empty());

    assert!(
        emit_fact(future_owner, subject_id_1.clone(), json.clone(), false)
            .await
            .is_err()
    );

    let json = json!({
        "ModOne": {
            "data": 150,
        }
    });
    emit_fact(old_owner, subject_id_1.clone(), json.clone(), true)
        .await
        .unwrap();

    let state = get_subject(old_owner, subject_id_1.clone(), Some(4), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, old_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, old_owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 4);
    assert_eq!(
        state.properties,
        json!({
            "one": 150, "three": 0, "two": 0
        })
    );

    let state =
        get_subject(owner_governance, subject_id_1.clone(), Some(4), true)
            .await
            .unwrap();
    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, old_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, old_owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 4);
    assert_eq!(
        state.properties,
        json!({
            "one": 150, "three": 0, "two": 0
        })
    );

    let state = get_subject(future_owner, subject_id_1.clone(), Some(3), true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, old_owner.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, old_owner.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 3);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );
}

#[test(tokio::test)]
// Un testigo nuevo reciba las copias de un sujeto que ya va por un sn != 0.
async fn test_dynamic_witnesses_1() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = &nodes[0].api;
    let creator = &nodes[1].api;
    let witness = &nodes[2].api;

    let governance_id =
        create_and_authorize_governance(owner_governance, vec![creator]).await;

    // add member to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": creator.public_key()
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
                        "AveNode1"
                    ]
                }
            },
            "tracker_schemas": {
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
                    "issuer": [
                        {
                            "name": "AveNode1",
                            "namespace": []
                        },
                    ]
                }
            },
            "schema": [
                {
                    "schema_id": "Example",

                        "add": {
                            "creator": [
                                {
                                    "name": "AveNode1",
                                    "namespace": [],
                                    "quantity": 1
                                }
                            ]
                        }

                }
            ]
        },
    });
    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id, ..) =
        create_subject(creator, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(creator, subject_id.clone(), json.clone(), true)
        .await
        .unwrap();

    let json = json!({
    "members": {
        "add": [
            {
                "name": "AveNode2",
                "key": witness.public_key()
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
        "schema": [
            {
                "schema_id": "Example",

                    "add": {
                        "witness": [
                            {
                                "name": "AveNode2",
                                "namespace": []
                            }
                        ]
                    }

            }
        ]
    }});

    witness
        .authorize_governance(governance_id.clone(), AuthWitness::None)
        .await
        .unwrap();

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 200,
        }
    });

    emit_fact(creator, subject_id.clone(), json.clone(), true)
        .await
        .unwrap();

    let _ = get_subject(witness, governance_id.clone(), None, true)
        .await
        .unwrap();

    let state = get_subject(owner_governance, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_eq!(
        state.properties,
        json!({
            "one": 200, "three": 0, "two": 0
        })
    );
    let state = get_subject(witness, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_eq!(
        state.properties,
        json!({
            "one": 200, "three": 0, "two": 0
        })
    );

    let state = get_subject(creator, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 2);
    assert_eq!(
        state.properties,
        json!({
            "one": 200, "three": 0, "two": 0
        })
    );
}

#[test(tokio::test)]
// Un testigo nuevo le pide la copia a otro testigo viejo.
async fn test_dynamic_witnesses_2() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = &nodes[0].api;
    let creator = &nodes[1].api;
    let witness = &nodes[2].api;
    let new_witness = &nodes[3].api;

    let governance_id = create_and_authorize_governance(
        owner_governance,
        vec![creator, witness],
    )
    .await;

    // add member to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": creator.public_key()
                },
                {
                    "name": "AveNode2",
                    "key": witness.public_key()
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
                        "AveNode1", "AveNode2"
                    ]
                }
            },
            "tracker_schemas": {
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
                    "issuer": [
                        {
                            "name": "AveNode1",
                            "namespace": []
                        },
                    ],
                    "witness": [
                        {
                            "name": "AveNode2",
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
                            "creator": [
                                {
                                    "name": "AveNode1",
                                    "namespace": [],
                                    "quantity": 1
                                }
                            ]
                        }

                }
            ]
        },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id, ..) =
        create_subject(creator, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(creator, subject_id.clone(), json.clone(), true)
        .await
        .unwrap();

    let json = json!({
    "members": {
        "add": [
            {
                "name": "AveNode3",
                "key": new_witness.public_key()
            }
        ]
    },
    "roles": {
        "governance": {
            "add": {
                "witness": [
                    "AveNode3"
                ]
            }
        },
        "schema": [
            {
                "schema_id": "Example",

                    "add": {
                        "witness": [
                            {
                                "name": "AveNode3",
                                "namespace": []
                            }
                        ]
                    }

            }
        ]
    }});

    new_witness
        .authorize_governance(
            governance_id.clone(),
            AuthWitness::One(
                PublicKey::from_str(witness.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();

    new_witness
        .authorize_governance(
            subject_id.clone(),
            AuthWitness::One(
                PublicKey::from_str(witness.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let _ = get_subject(new_witness, governance_id.clone(), None, true)
        .await
        .unwrap();

    new_witness
        .update_subject(subject_id.clone())
        .await
        .unwrap();

    let state = get_subject(witness, subject_id.clone(), None, true)
        .await
        .unwrap();

    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );
    let state = get_subject(new_witness, subject_id.clone(), Some(1), true)
        .await
        .unwrap();

    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );
    let state = get_subject(creator, subject_id.clone(), None, true)
        .await
        .unwrap();

    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );
    let state = get_subject(owner_governance, subject_id.clone(), None, true)
        .await
        .unwrap();

    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    let json = json!({
        "roles": {
            "schema": [
                {
                    "schema_id": "Example",
                    "change": {
                        "creator": [
                            {
                                "actual_name": "AveNode1",
                                "actual_namespace": [],
                                "new_witnesses": []
                            }
                        ]
                    }
                }
            ]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let json = json!({
        "ModTwo": {
            "data": 200,
        }
    });

    emit_fact(creator, subject_id.clone(), json, true)
        .await
        .unwrap();

    let state = creator.get_subject_state(subject_id.clone()).await.unwrap();
    assert_eq!(state.sn, 2);

    let state = witness.get_subject_state(subject_id.clone()).await.unwrap();
    assert_eq!(state.sn, 1);

    let state = new_witness
        .get_subject_state(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(state.sn, 1);
}

#[test(tokio::test)]
// EL Owner_governance es testigo pero Witnesses no es testigo explicito, no recibe copia.
// Un testigo nuevo reciba las copias de un sujeto que ya va por un sn != 0.
async fn test_dynamic_witnesses_explicit_1() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = &nodes[0].api;
    let creator = &nodes[1].api;
    let witness = &nodes[2].api;

    let governance_id = create_and_authorize_governance(
        owner_governance,
        vec![creator, witness],
    )
    .await;

    // add member to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": creator.public_key()
                },
                                {
                    "name": "AveNode2",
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
                        "AveNode1", "AveNode2"
                    ]
                }
            },
            "tracker_schemas": {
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
                    "issuer": [
                        {
                            "name": "AveNode1",
                            "namespace": []
                        },
                    ]
                }
            },
            "schema": [
                {
                    "schema_id": "Example",

                        "add": {
                            "creator": [
                                {
                                    "name": "AveNode1",
                                    "namespace": [],
                                    "witnesses": [
                                        {
                                            "name": "AveNode2",
                                            "viewpoints": ["AllViewpoints"]
                                        }
                                    ],
                                    "quantity": 1
                                }
                            ]
                        }

                }
            ]
        },
    });
    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id, ..) =
        create_subject(creator, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(creator, subject_id.clone(), json.clone(), true)
        .await
        .unwrap();

    owner_governance
        .authorize_governance(
            subject_id.clone(),
            AuthWitness::One(
                PublicKey::from_str(creator.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();

    owner_governance
        .update_subject(subject_id.clone())
        .await
        .unwrap();

    let state = get_subject(creator, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );
    let state = get_subject(witness, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    owner_governance
        .get_subject_state(subject_id.clone())
        .await
        .unwrap_err();
}

#[test(tokio::test)]
// 2 sujetos, con diferentes namespace, el owner es testigo no explicito de uno,
// el otro tiene un testigo explicito pero no es el owner
// witness recibe la copia del testigo 1 y owner del 2.
async fn test_dynamic_witnesses_explicit_2() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = &nodes[0].api;
    let creator = &nodes[1].api;
    let witness = &nodes[2].api;

    let governance_id = create_and_authorize_governance(
        owner_governance,
        vec![creator, witness],
    )
    .await;

    // add member to governance
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": creator.public_key()
                },
                                {
                    "name": "AveNode2",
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
                        "AveNode1", "AveNode2"
                    ]
                }
            },
            "tracker_schemas": {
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
                    "issuer": [
                        {
                            "name": "AveNode1",
                            "namespace": []
                        },
                    ]
                }
            },
            "schema": [
                {
                    "schema_id": "Example",

                        "add": {
                            "creator": [
                                {
                                    "name": "AveNode1",
                                    "namespace": [],
                                    "witnesses": [
                                        {
                                            "name": "AveNode2",
                                            "viewpoints": ["AllViewpoints"]
                                        }
                                    ],
                                    "quantity": 1
                                },
                                {
                                    "name": "AveNode1",
                                    "namespace": ["Spain"],
                                    "quantity": 1
                                }
                            ]
                        }

                }
            ]
        },
    });
    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id_1, ..) =
        create_subject(creator, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    let (subject_id_2, ..) = create_subject(
        creator,
        governance_id.clone(),
        "Example",
        "Spain",
        true,
    )
    .await
    .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(creator, subject_id_1.clone(), json.clone(), true)
        .await
        .unwrap();

    emit_fact(creator, subject_id_2.clone(), json.clone(), true)
        .await
        .unwrap();

    let state = get_subject(creator, subject_id_1.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );
    let state = get_subject(witness, subject_id_1.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    owner_governance
        .get_subject_state(subject_id_1.clone())
        .await
        .unwrap_err();

    let state = get_subject(creator, subject_id_2.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id_2.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "Spain");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );
    let state = get_subject(owner_governance, subject_id_2.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.subject_id, subject_id_2.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "Spain");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, creator.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, creator.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 100, "three": 0, "two": 0
        })
    );

    witness
        .get_subject_state(subject_id_2.clone())
        .await
        .unwrap_err();
}

#[test(tokio::test)]
// una red sin validadores ni evaluadores para el esquema,
// Vemos que se reinicia la request y la abortamos manualmente.
async fn test_no_subject_validator() {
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

    // add member to governance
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
            "schema": [
                {
                    "schema_id": "Example",
                        "add": {
                            "creator": [
                                {
                                    "name": "Owner",
                                    "namespace": [],
                                    "quantity": 1
                                }
                            ]
                        }

                }
            ]
        },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id, request_id) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await
    .unwrap();

    let _ = wait_request_state(
        owner_governance,
        request_id.clone(),
        Some(RequestState::RebootTimeOut {
            seconds: 0,
            count: 0,
        }),
    )
    .await
    .unwrap();

    owner_governance
        .manual_request_abort(subject_id.clone())
        .await
        .unwrap();

    wait_request_state(
        owner_governance,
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
        get_abort_request(owner_governance, subject_id.clone(), request_id)
            .await
            .unwrap();
    assert_eq!(aborts.events.len(), 1);
    assert_eq!(
        aborts.events[0].error,
        "The user manually aborted the request"
    );
}

#[test(tokio::test)]
// una red evaluadores para el esquema,
// Vemos que se reinicia la request y la abortamos manualmente.
async fn test_no_subject_evaluator() {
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

    // add member to governance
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
            "schema": [
                {
                    "schema_id": "Example",
                        "add": {
                            "validator": [
                                {
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ],
                            "creator": [
                                {
                                    "name": "Owner",
                                    "namespace": [],
                                    "quantity": 1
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
        },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        true,
    )
    .await
    .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    let request_id =
        emit_fact(owner_governance, subject_id.clone(), json.clone(), false)
            .await
            .unwrap();

    let _ = wait_request_state(
        owner_governance,
        request_id.clone(),
        Some(RequestState::RebootTimeOut {
            seconds: 0,
            count: 0,
        }),
    )
    .await
    .unwrap();

    owner_governance
        .manual_request_abort(subject_id.clone())
        .await
        .unwrap();

    wait_request_state(
        owner_governance,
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
        get_abort_request(owner_governance, subject_id.clone(), request_id)
            .await
            .unwrap();
    assert_eq!(aborts.events.len(), 1);
    assert_eq!(
        aborts.events[0].error,
        "The user manually aborted the request"
    );

    let state = get_subject(owner_governance, subject_id.clone(), None, true)
        .await
        .unwrap();

    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 0);
    assert_eq!(
        state.properties,
        json!({
            "one": 0, "three": 0, "two": 0
        })
    );
}

#[test(tokio::test)]
// No es issuer
async fn test_no_subject_issuer() {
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

    // add member to governance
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
            "schema": [
                {
                    "schema_id": "Example",
                        "add": {
                            "validator": [
                                {
                                    "name": "Owner",
                                    "namespace": []
                                }
                            ],
                            "creator": [
                                {
                                    "name": "Owner",
                                    "namespace": [],
                                    "quantity": 1
                                }
                            ]
                        }

                }
            ]
        },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        true,
    )
    .await
    .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });

    emit_fact(owner_governance, subject_id.clone(), json.clone(), true)
        .await
        .unwrap_err();

    let state = get_subject(owner_governance, subject_id.clone(), None, true)
        .await
        .unwrap();

    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 0);
    assert_eq!(
        state.properties,
        json!({
            "one": 0, "three": 0, "two": 0
        })
    );
}

#[test(tokio::test)]
// Testear 300 eventos sin cooldown para un sujeto
async fn test_300_events() {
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
                                    "quantity": 1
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

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id_1, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        true,
    )
    .await
    .unwrap();

    for i in 0..300 {
        // emit event to subject
        let json = json!({
            "ModOne": {
                "data": 1 + i,
            }
        });

        let request = EventRequest::Fact(FactRequest {
            subject_id: subject_id_1.clone(),
            payload: ValueWrapper(json),
            viewpoints: Default::default(),
        });
        let _response = owner_governance.own_request(request).await.unwrap();
    }

    let state =
        get_subject(owner_governance, subject_id_1.clone(), Some(300), false)
            .await
            .unwrap();
    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 300);
    assert_eq!(
        state.properties,
        json!({
            "one": 300, "three": 0, "two": 0
        })
    );
}

#[test(tokio::test)]
// Definimos 2 validadores con Quorum 1, pero solo funciona uno.
// Hay que tener en cuenta que seleccionar uno es rng, puede seleccionar
// uno que esté o que no
async fn test_subj_no_all_validators() {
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
                                },
                                {
                                    "name": "offline",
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
                                    "quantity": 1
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
        },
        "policies": {
            "schema": [
                {
                    "schema_id": "Example",

                        "change": {
                           "evaluate": {
                                "fixed": 1
                           },
                           "validate": {
                                "fixed": 1
                           }
                        }

                }
            ]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id_1, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        true,
    )
    .await
    .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 1,
        }
    });

    let request = EventRequest::Fact(FactRequest {
        subject_id: subject_id_1.clone(),
        payload: ValueWrapper(json),
        viewpoints: Default::default(),
    });
    let _response = owner_governance.own_request(request).await.unwrap();

    let state =
        get_subject(owner_governance, subject_id_1.clone(), Some(1), false)
            .await
            .unwrap();

    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 1, "three": 0, "two": 0
        })
    );
}

#[test(tokio::test)]
//  Verificar que update protocol actualiza pasivamente la un tracker, a un testigo no al creator.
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

    let owner_governance = nodes[0].api.clone();
    let future_witness = nodes[1].api.clone();
    let creator = nodes[2].api.clone();

    let governance_id = create_and_authorize_governance(
        &owner_governance,
        vec![&future_witness, &creator],
    )
    .await;

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": future_witness.public_key()
                },
                {
                    "name": "AveNode3",
                    "key": creator.public_key()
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
                            }
                        ],
                        "creator": [
                            {
                                "name": "AveNode3",
                                "namespace": [],
                                "quantity": 1
                            }
                        ],
                        "issuer": [
                            {
                                "name": "AveNode3",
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

    let _ = get_subject(&future_witness, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    let _ = get_subject(&creator, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    let (subject_id, ..) =
        create_subject(&creator, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });
    emit_fact(&creator, subject_id.clone(), json, true)
        .await
        .unwrap();

    assert!(
        future_witness
            .get_subject_state(subject_id.clone())
            .await
            .is_err()
    );

    let _ = get_subject(&creator, subject_id.clone(), Some(1), true)
        .await
        .unwrap();

    let _ = get_subject(&owner_governance, subject_id.clone(), Some(1), true)
        .await
        .unwrap();

    nodes[2].token.cancel();
    join_all(nodes[2].handler.iter_mut()).await;

    let json = json!({
        "roles": {
            "tracker_schemas": {
                "add": {
                    "witness": [
                        {
                            "name": "AveNode2",
                            "namespace": []
                        }
                    ]
                }
            }
        }
    });

    emit_fact(&owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let _ = get_subject(&future_witness, subject_id.clone(), Some(1), false)
        .await
        .unwrap();
}

#[test(tokio::test)]
// Definimos 2 validadores con Quorum 1, pero solo funciona uno.
// Hay que tener en cuenta que seleccionar uno es rng, puede seleccionar
// uno que esté o que no
async fn test_subj_no_all_evaluators() {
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
                                },
                                {
                                    "name": "offline",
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
                                    "quantity": 1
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
        },
        "policies": {
            "schema": [
                {
                    "schema_id": "Example",

                        "change": {
                           "evaluate": {
                                "fixed": 1
                           },
                           "validate": {
                                "fixed": 1
                           }
                        }

                }
            ]
        }
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id_1, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        true,
    )
    .await
    .unwrap();

    // emit event to subject
    let json = json!({
        "ModOne": {
            "data": 1,
        }
    });

    let request = EventRequest::Fact(FactRequest {
        subject_id: subject_id_1.clone(),
        payload: ValueWrapper(json),
        viewpoints: Default::default(),
    });
    let _response = owner_governance.own_request(request).await.unwrap();

    let state =
        get_subject(owner_governance, subject_id_1.clone(), Some(1), false)
            .await
            .unwrap();

    assert_eq!(state.subject_id, subject_id_1.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.genesis_gov_version, 1);
    assert_eq!(state.namespace, "");
    assert_eq!(state.schema_id, "Example");
    assert_eq!(state.owner, owner_governance.public_key());
    assert_eq!(state.new_owner, None);
    assert_eq!(state.creator, owner_governance.public_key());
    assert!(state.active);
    assert_eq!(state.sn, 1);
    assert_eq!(
        state.properties,
        json!({
            "one": 1, "three": 0, "two": 0
        })
    );
}

#[test(tokio::test)]
// Creator infinity, falla porque no hay validadores, luego se completan todas las creaciones.
async fn test_infinty_creations() {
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

    // add member to governance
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
            "schema": [
                {
                    "schema_id": "Example",

                        "add": {
                            "creator": [
                                {
                                    "name": "Owner",
                                    "namespace": [],
                                    "quantity": "infinity"
                                }
                            ]
                        }

                }
            ]
        },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id_1, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await
    .unwrap();

    let (subject_id_2, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await
    .unwrap();

    let (subject_id_3, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await
    .unwrap();

    let (subject_id_4, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await
    .unwrap();

    let (subject_id_5, request_id) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await
    .unwrap();

    let _ = wait_request_state(
        owner_governance,
        request_id.clone(),
        Some(RequestState::RebootTimeOut {
            seconds: 0,
            count: 0,
        }),
    )
    .await
    .unwrap();

    let json = json!({
        "roles": {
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
                        }

                }
            ]
        },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let _state =
        get_subject(owner_governance, subject_id_1.clone(), Some(0), true)
            .await
            .unwrap();

    let _state =
        get_subject(owner_governance, subject_id_2.clone(), Some(0), true)
            .await
            .unwrap();

    let _state =
        get_subject(owner_governance, subject_id_3.clone(), Some(0), true)
            .await
            .unwrap();

    let _state =
        get_subject(owner_governance, subject_id_4.clone(), Some(0), true)
            .await
            .unwrap();

    let _state =
        get_subject(owner_governance, subject_id_5.clone(), Some(0), true)
            .await
            .unwrap();
}

#[test(tokio::test)]
// Creator Quantity 2, falla porque no hay validadores, luego se completa 2 creaciones.
async fn test_quantity_creations() {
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

    // add member to governance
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
        },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    // create subject
    let (subject_id_1, request_id_1) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await
    .unwrap();

    let (subject_id_2, request_id_2) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await
    .unwrap();

    let (subject_id_3, request_id_3) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await
    .unwrap();

    let (subject_id_4, request_id_4) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await
    .unwrap();

    let (subject_id_5, request_id_5) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        false,
    )
    .await
    .unwrap();

    let _ = wait_request_state(
        owner_governance,
        request_id_5.clone(),
        Some(RequestState::RebootTimeOut {
            seconds: 0,
            count: 0,
        }),
    )
    .await
    .unwrap();

    let json = json!({
        "roles": {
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
                        }

                }
            ]
        },
    });

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    wait_request(owner_governance, request_id_1).await.unwrap();
    wait_request(owner_governance, request_id_2).await.unwrap();
    wait_request(owner_governance, request_id_3).await.unwrap();
    wait_request(owner_governance, request_id_4).await.unwrap();
    wait_request(owner_governance, request_id_5).await.unwrap();

    let mut error = 0;
    if owner_governance
        .get_subject_state(subject_id_1)
        .await
        .is_err()
    {
        error += 1;
    }
    if owner_governance
        .get_subject_state(subject_id_2)
        .await
        .is_err()
    {
        error += 1;
    }
    if owner_governance
        .get_subject_state(subject_id_3)
        .await
        .is_err()
    {
        error += 1;
    }
    if owner_governance
        .get_subject_state(subject_id_4)
        .await
        .is_err()
    {
        error += 1;
    }
    if owner_governance
        .get_subject_state(subject_id_5)
        .await
        .is_err()
    {
        error += 1;
    }

    assert_eq!(error, 3);
}

#[test(tokio::test)]
async fn test_tracker_fact_viewpoints_accept_valid_values() {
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
                        "validator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ],
                        "evaluator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ],
                        "creator": [
                            {
                                "name": "Owner",
                                "namespace": [],
                                "quantity": 1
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

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        true,
    )
    .await
    .unwrap();

    let request = EventRequest::Fact(FactRequest {
        subject_id: subject_id.clone(),
        payload: ValueWrapper(json!({
            "ModOne": {
                "data": 1
            }
        })),
        viewpoints: BTreeSet::new(),
    });
    let response = owner_governance.own_request(request).await.unwrap();
    wait_request(owner_governance, response.request_id)
        .await
        .unwrap();

    let request = EventRequest::Fact(FactRequest {
        subject_id: subject_id.clone(),
        payload: ValueWrapper(json!({
            "ModOne": {
                "data": 2
            }
        })),
        viewpoints: BTreeSet::from(["agua".to_owned()]),
    });
    let response = owner_governance.own_request(request).await.unwrap();
    wait_request(owner_governance, response.request_id)
        .await
        .unwrap();

    let request = EventRequest::Fact(FactRequest {
        subject_id: subject_id.clone(),
        payload: ValueWrapper(json!({
            "ModOne": {
                "data": 3
            }
        })),
        viewpoints: BTreeSet::from(["agua".to_owned(), "basura".to_owned()]),
    });
    let response = owner_governance.own_request(request).await.unwrap();
    wait_request(owner_governance, response.request_id)
        .await
        .unwrap();

    let state =
        get_subject(owner_governance, subject_id.clone(), Some(3), true)
            .await
            .unwrap();

    assert_eq!(state.subject_id, subject_id.to_string());
    assert_eq!(state.governance_id, governance_id.to_string());
    assert_eq!(state.sn, 3);
    assert_eq!(
        state.properties,
        json!({
            "one": 3,
            "two": 0,
            "three": 0
        })
    );
}

#[test(tokio::test)]
async fn test_tracker_fact_viewpoints_reject_invalid_values() {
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
                    "id": "Example",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {
                        "one": 0,
                        "two": 0,
                        "three": 0
                    },
                    "viewpoints": ["agua", "basura"]
                },
                {
                    "id": "Plain",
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
            "schema": [
                {
                    "schema_id": "Example",
                    "add": {
                        "validator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ],
                        "evaluator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ],
                        "creator": [
                            {
                                "name": "Owner",
                                "namespace": [],
                                "quantity": 1
                            }
                        ],
                        "issuer": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ]
                    }
                },
                {
                    "schema_id": "Plain",
                    "add": {
                        "validator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ],
                        "evaluator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ],
                        "creator": [
                            {
                                "name": "Owner",
                                "namespace": [],
                                "quantity": 1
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

    emit_fact(owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (example_subject_id, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Example",
        "",
        true,
    )
    .await
    .unwrap();

    let (plain_subject_id, ..) = create_subject(
        owner_governance,
        governance_id.clone(),
        "Plain",
        "",
        true,
    )
    .await
    .unwrap();

    let request = EventRequest::Fact(FactRequest {
        subject_id: governance_id.clone(),
        payload: ValueWrapper(json!({
            "members": {
                "add": [
                    {
                        "name": "Alice",
                        "key": owner_governance.public_key()
                    }
                ]
            }
        })),
        viewpoints: BTreeSet::from(["agua".to_owned()]),
    });
    assert!(owner_governance.own_request(request).await.is_err());

    let request = EventRequest::Fact(FactRequest {
        subject_id: plain_subject_id.clone(),
        payload: ValueWrapper(json!({
            "ModOne": {
                "data": 1
            }
        })),
        viewpoints: BTreeSet::from(["agua".to_owned()]),
    });
    assert!(owner_governance.own_request(request).await.is_err());

    let request = EventRequest::Fact(FactRequest {
        subject_id: example_subject_id.clone(),
        payload: ValueWrapper(json!({
            "ModOne": {
                "data": 1
            }
        })),
        viewpoints: BTreeSet::from(["NoViewpoints".to_owned()]),
    });
    assert!(owner_governance.own_request(request).await.is_err());

    let request = EventRequest::Fact(FactRequest {
        subject_id: example_subject_id.clone(),
        payload: ValueWrapper(json!({
            "ModOne": {
                "data": 1
            }
        })),
        viewpoints: BTreeSet::from(["AllViewpoints".to_owned()]),
    });
    assert!(owner_governance.own_request(request).await.is_err());

    let request = EventRequest::Fact(FactRequest {
        subject_id: example_subject_id.clone(),
        payload: ValueWrapper(json!({
            "ModOne": {
                "data": 1
            }
        })),
        viewpoints: BTreeSet::from(["vidrio".to_owned()]),
    });
    assert!(owner_governance.own_request(request).await.is_err());

    let state = get_subject(
        owner_governance,
        example_subject_id.clone(),
        Some(0),
        true,
    )
    .await
    .unwrap();
    assert_eq!(state.subject_id, example_subject_id.to_string());
    assert_eq!(state.sn, 0);

    let state =
        get_subject(owner_governance, plain_subject_id.clone(), Some(0), true)
            .await
            .unwrap();
    assert_eq!(state.subject_id, plain_subject_id.to_string());
    assert_eq!(state.sn, 0);
}

#[test(tokio::test)]
// E11: Emisor no tiene el subject (tracker o gov)
//
// Qué se prueba:
//   Si un nodo intenta actuar como emisor para un subject que no tiene
//   en su DB, `build_distribution_batch` / `build_last_sn_offer` / `check_witness`
//   retorna `SubjectNotFound`.
//
// Setup sugerido:
//   1. Nodo A tiene el subject; nodo B no.
//   2. B intenta responder a una solicitud de ledger de A.
//   3. O bien: B intenta emitir un `DistributionLedgerRes` manual.
//   4. Verificar `SubjectNotFound`.
//
async fn test_emisor_subject_not_found() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner = &nodes[0].api;
    let stranger = &nodes[1].api;

    let governance_id =
        create_and_authorize_governance(owner, vec![stranger]).await;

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
            "schema": [
                {
                    "schema_id": "Example",
                    "add": {
                        "validator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ],
                        "evaluator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ],
                        "creator": [
                            {
                                "name": "Owner",
                                "namespace": [],
                                "quantity": 1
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

    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id, ..) =
        create_subject(owner, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // Stranger no tiene el subject en su DB
    assert!(
        stranger
            .get_subject_state(subject_id.clone())
            .await
            .is_err()
    );

    // Stranger intenta manual_distribution del subject que no tiene
    // Debe fallar porque no es owner ni ha rechazado el transfer
    let result = stranger.manual_distribution(subject_id.clone()).await;
    assert!(result.is_err());
}

#[test(tokio::test)]
// E13: Emisor tracker — receptor actualizado más allá de window del emisor
//
// Qué se prueba:
//   Owner tiene subject hasta SN=15. Witness W tiene SN=10.
//   W no puede sincronizar más allá de SN=10 porque su witness window
//   fue cerrada al eliminarlo de creator witnesses.
//   `build_distribution_batch` o `get_tracker_window` retorna
//   `ActualSnBiggerThanWitness`.
//
// Setup:
//   1. Crear owner + witness W.
//   2. W es governance witness y creator witness explícito.
//   3. Owner crea subject y emite facts 1..=10 (SN=10).
//   4. W obtiene el subject en SN=10.
//   5. Owner emite gobernanza que elimina a W de creator witnesses.
//   6. Owner emite facts 11..=15 (SN=15).
//   7. W se apaga y se reinicia con las mismas DBs.
//   8. W se autentica con owner e intenta update_subject.
//   9. W permanece en SN=10 porque su witness window está cerrada.
//
async fn test_emisor_actual_sn_bigger_than_witness_tracker() {
    let (mut nodes, dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner = nodes[0].api.clone();
    let witness = nodes[1].api.clone();
    let owner_pk = PublicKey::from_str(owner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&witness]).await;

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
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
                        "AveNode2"
                    ]
                }
            },
            "schema": [
                {
                    "schema_id": "Example",
                    "add": {
                        "validator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ],
                        "evaluator": [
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
                                "quantity": 1,
                                "witnesses": [
                                    {
                                        "name": "AveNode2",
                                        "viewpoints": ["AllViewpoints"]
                                    }
                                ]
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

    emit_fact(&owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id, ..) =
        create_subject(&owner, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // Owner emits facts 1..=10 (subject reaches SN=10)
    for i in 1..=10 {
        let json = json!({
            "ModOne": {
                "data": i,
            }
        });
        emit_fact(&owner, subject_id.clone(), json, true)
            .await
            .unwrap();
    }

    // W obtains the subject at SN=10
    let _ = get_subject(&witness, subject_id.clone(), Some(10), true)
        .await
        .unwrap();

    // Owner emits a governance fact that removes W from creator witnesses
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
                                "new_witnesses": []
                            }
                        ]
                    }
                }
            ]
        }
    });

    emit_fact(&owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    // Owner emits more facts 11..=15 (subject reaches SN=15)
    for i in 11..=15 {
        let json = json!({
            "ModOne": {
                "data": i,
            }
        });
        emit_fact(&owner, subject_id.clone(), json, true)
            .await
            .unwrap();
    }

    // W is shut down
    nodes[1].token.cancel();
    join_all(nodes[1].handler.iter_mut()).await;

    // W is restarted with the SAME local_db and ext_db preserved
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let listen_address = format!("/memory/{}", port);
    let peers = vec![RoutingNode {
        peer_id: owner.peer_id().to_string(),
        address: vec![nodes[0].listen_address.clone()],
    }];

    let (restarted_witness, _dirs2) = create_node(CreateNodeConfig {
        node_type: ave_network::NodeType::Bootstrap,
        listen_address,
        peers,
        always_accept: true,
        keys: Some(nodes[1].keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    let restarted_api = restarted_witness.api.clone();
    node_running(&restarted_api).await.unwrap();

    // W authenticates with owner for the subject
    restarted_api
        .authorize_governance(subject_id.clone(), AuthWitness::One(owner_pk))
        .await
        .unwrap();

    // W attempts update_subject
    restarted_api
        .update_subject(subject_id.clone())
        .await
        .unwrap();

    // After a short sleep, verify that W is still at SN=10 (not 15)
    tokio::time::sleep(Duration::from_secs(3)).await;

    let state = restarted_api
        .get_subject_state(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(state.sn, 10);
}

#[test(tokio::test)]
// E14: Governance witness removed from governance witnesses cannot sync further updates.
//
// Qué se prueba:
//   W es testigo de gobernanza y obtiene la gobernanza hasta SN=10.
//   El owner emite un evento que elimina a W de los testigos de gobernanza.
//   El owner continúa emitiendo hasta SN=15. W se reinicia con sus DBs
//   preservadas, pero al intentar sincronizar es rechazado porque ya no
//   es miembro. W se queda en SN=10.
//
// Setup:
//   1. Crear governance.
//   2. Añadir W como miembro y testigo de gobernanza.
//   3. Emitir eventos hasta SN=10.
//   4. W obtiene la gobernanza en SN=10.
//   5. Owner elimina a W de los testigos de gobernanza.
//   6. Owner emite más eventos hasta SN=15.
//   7. W se apaga.
//   8. W se reinicia con las mismas DBs.
//   9. W intenta sincronizar pero es rechazado.
//   10. W sigue en SN=10.
//
// Nota: El caso `ActualSnBiggerThanWitness` para governance no es
// implementable en tests de integración puros sin manipulación de DB.
// Este test verifica el escenario más cercano: un testigo de gobernanza
// que es removido y pierde acceso a actualizaciones futuras.
async fn test_emisor_actual_sn_bigger_than_witness_gov() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner = nodes[0].api.clone();
    let witness = nodes[1].api.clone();
    let owner_pk = PublicKey::from_str(owner.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&witness]).await;

    // Add W as governance member and witness
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": witness.public_key()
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
            }
        }
    });
    emit_fact(&owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    // Emit more governance events until SN=10 (9 more facts)
    for i in 2..=10 {
        let keys = KeyPair::Ed25519(Ed25519Signer::generate().unwrap());
        let node = format!("fake{}", i);

        let json = json!({
            "members": {
                "add": [
                    {
                        "name": node,
                        "key": keys.public_key()
                    },
                ]
            },
        });

        emit_fact(&owner, governance_id.clone(), json, true)
            .await
            .unwrap();
    }

    let _ = get_subject(&witness, governance_id.clone(), Some(10), true)
        .await
        .unwrap();

    // Owner emits governance fact that removes W from governance witnesses
    let json = json!({
        "members": {
            "remove": ["AveNode2"]
        }
    });
    emit_fact(&owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    // Owner emits more events until governance reaches SN=15 (4 more facts)
    for i in 11..=14 {
        let keys = KeyPair::Ed25519(Ed25519Signer::generate().unwrap());
        let node = format!("fake{}", i);

        let json = json!({
            "members": {
                "add": [
                    {
                        "name": node,
                        "key": keys.public_key()
                    },
                ]
            },
        });

        emit_fact(&owner, governance_id.clone(), json, true)
            .await
            .unwrap();
    }

    // W authenticates with owner for the governance
    witness
        .authorize_governance(governance_id.clone(), AuthWitness::One(owner_pk))
        .await
        .unwrap();

    // W attempts update_subject
    witness.update_subject(governance_id.clone()).await.unwrap();

    // After a short sleep, verify W still has SN=10 (not 15)
    tokio::time::sleep(Duration::from_secs(3)).await;

    let state = witness
        .get_subject_state(governance_id.clone())
        .await
        .unwrap();
    assert_eq!(state.sn, 10);
}

#[test(tokio::test)]
// E15: Emisor no tiene acceso de witness para tracker
//
// Qué se prueba:
//   Emisor es witness de la gobernanza pero NO tiene acceso de witness
//   para el tracker específico (ej: namespace no coincide). El owner
//   rechaza con `SenderNoAccess` cuando W intenta sincronizarse.
//
// Setup:
//   1. Governance con witness W que tiene acceso solo a namespace="Spain".
//   2. Tracker con namespace="France".
//   3. W intenta obtener el tracker.
//   4. `SenderNoAccess`.
//
async fn test_emisor_sender_no_access() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner = &nodes[0].api;
    let witness_spain = &nodes[1].api;

    let governance_id =
        create_and_authorize_governance(owner, vec![witness_spain]).await;

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": witness_spain.public_key()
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
            "tracker_schemas": {
                "add": {
                    "witness": [
                        {
                            "name": "AveNode2",
                            "namespace": ["Spain"]
                        }
                    ]
                }
            },
            "schema": [
                {
                    "schema_id": "Example",
                    "add": {
                        "validator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ],
                        "evaluator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            }
                        ],
                        "creator": [
                            {
                                "name": "Owner",
                                "namespace": ["France"],
                                "quantity": 1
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

    emit_fact(owner, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id, ..) =
        create_subject(owner, governance_id.clone(), "Example", "France", true)
            .await
            .unwrap();

    // W no debe tener el subject (namespace France no coincide con Spain)
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        witness_spain
            .get_subject_state(subject_id.clone())
            .await
            .is_err()
    );

    // W se autentica con owner para el subject
    let owner_pk = PublicKey::from_str(owner.public_key()).unwrap();
    witness_spain
        .authorize_governance(subject_id.clone(), AuthWitness::One(owner_pk))
        .await
        .unwrap();

    // W intenta update_subject
    witness_spain
        .update_subject(subject_id.clone())
        .await
        .unwrap();

    // Tras un tiempo, W sigue sin tener el subject
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        witness_spain
            .get_subject_state(subject_id.clone())
            .await
            .is_err()
    );

    // Owner intenta manual_distribution → debe fallar porque no hay witnesses elegibles
    let result = owner.manual_distribution(subject_id.clone()).await;
    assert!(result.is_err());
}

#[test(tokio::test)]
// Una request atascada en la fase de validación (un validador caído y
// quórum Majority que lo exige) se puede abortar manualmente con
// limpieza: el manager para la fase con reintentos de red en vuelo,
// registra el abort y el sujeto no avanza.
async fn test_subject_validation_request_aborted_manually() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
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
        always_accept: true,
        ..Default::default()
    })
    .await;
    node_running(&node2.api).await.unwrap();

    let governance_id =
        create_and_authorize_governance(node1, vec![&node2.api]).await;

    // SN 1: AveNode2 pasa a ser validador del esquema. Con 2
    // validadores y quórum Majority se exige el visto bueno de ambos.
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": node2.api.public_key()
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
                            },
                            {
                                "name": "AveNode2",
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
                                "quantity": "infinity"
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

    get_subject(node1, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    node2
        .api
        .update_subject(governance_id.clone())
        .await
        .unwrap();
    get_subject(&node2.api, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    // El sujeto se crea con AveNode2 vivo: la validación cierra.
    let (subject_id, ..) =
        create_subject(node1, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // Con AveNode2 caído la validación no puede cerrar el quórum: la
    // fase se queda reintentando el envío de red.
    node2.token.cancel();
    join_all(node2.handler.iter_mut()).await;

    let request_id = emit_fact(
        node1,
        subject_id.clone(),
        json!({ "ModOne": { "data": 100 } }),
        false,
    )
    .await
    .unwrap();

    // Se espera a que la fase de validación esté en vuelo.
    wait_request_state(
        node1,
        request_id.clone(),
        Some(RequestState::Validation),
    )
    .await
    .unwrap();

    // Abort manual con la fase de validación en vuelo.
    node1
        .manual_request_abort(subject_id.clone())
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

    let aborts = get_abort_request(node1, subject_id.clone(), request_id)
        .await
        .unwrap();
    assert_eq!(aborts.events.len(), 1);
    assert_eq!(
        aborts.events[0].error,
        "The user manually aborted the request"
    );

    // El sujeto no ha avanzado: sigue en el SN 0.
    let state = get_subject(node1, subject_id.clone(), Some(0), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 0);
}

#[test(tokio::test)]
// Una request atascada en la fase de evaluación (un evaluador caído y
// quórum Majority que lo exige) se puede abortar manualmente con
// limpieza: el manager para la fase con reintentos de red en vuelo,
// registra el abort y el sujeto no avanza.
async fn test_subject_evaluation_request_aborted_manually() {
    let (nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            always_accept: true,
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
        always_accept: true,
        ..Default::default()
    })
    .await;
    node_running(&node2.api).await.unwrap();

    let governance_id =
        create_and_authorize_governance(node1, vec![&node2.api]).await;

    // SN 1: AveNode2 pasa a ser evaluador del esquema. Con 2
    // evaluadores y quórum Majority se exige el visto bueno de ambos.
    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": node2.api.public_key()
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
            "schema": [
                {
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [
                            {
                                "name": "Owner",
                                "namespace": []
                            },
                            {
                                "name": "AveNode2",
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
                                "quantity": "infinity"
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

    get_subject(node1, governance_id.clone(), Some(1), true)
        .await
        .unwrap();

    // El sujeto se crea con validación solo del owner: AveNode2 no
    // participa y no necesita estar sincronizado.
    let (subject_id, ..) =
        create_subject(node1, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // Con AveNode2 caído la evaluación no puede cerrar el quórum: la
    // fase se queda reintentando el envío de red.
    node2.token.cancel();
    join_all(node2.handler.iter_mut()).await;

    let request_id = emit_fact(
        node1,
        subject_id.clone(),
        json!({ "ModOne": { "data": 100 } }),
        false,
    )
    .await
    .unwrap();

    // Se espera a que la fase de evaluación esté en vuelo.
    wait_request_state(
        node1,
        request_id.clone(),
        Some(RequestState::Evaluation),
    )
    .await
    .unwrap();

    // Abort manual con la fase de evaluación en vuelo.
    node1
        .manual_request_abort(subject_id.clone())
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

    let aborts = get_abort_request(node1, subject_id.clone(), request_id)
        .await
        .unwrap();
    assert_eq!(aborts.events.len(), 1);
    assert_eq!(
        aborts.events[0].error,
        "The user manually aborted the request"
    );

    // El sujeto no ha avanzado: sigue en el SN 0.
    let state = get_subject(node1, subject_id.clone(), Some(0), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 0);
}

/// NS setup: owner bootstrap + one creator with a schema-level
/// Creator grant at `grant_ns` (segments, e.g. `["ventas"]`).
/// Returns (owner, creator, governance_id) synced at v1.
async fn ns_setup_with_creator(
    grant_ns: serde_json::Value,
    quantity: serde_json::Value,
) -> (
    common::NodeData,
    common::NodeData,
    ave_common::identity::DigestIdentifier,
) {
    let (mut nodes, _dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes.remove(0);
    let creator = nodes.remove(0);
    let _ = nodes;
    node_running(&owner.api).await.unwrap();
    node_running(&creator.api).await.unwrap();

    let governance_id =
        create_and_authorize_governance(&owner.api, vec![&creator.api]).await;

    let json = json!({
        "members": {
            "add": [
                { "name": "AveNode2", "key": creator.api.public_key() }
            ]
        },
        "schemas": {
            "add": [
                {
                    "id": "Example",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": { "one": 0, "two": 0, "three": 0 }
                }
            ]
        },
        "roles": {
            "governance": {
                "add": { "witness": ["AveNode2"] }
            },
            "schema": [
                {
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [
                            { "name": "Owner", "namespace": [] }
                        ],
                        "validator": [
                            { "name": "Owner", "namespace": [] }
                        ],
                        "witness": [
                            { "name": "Owner", "namespace": [] }
                        ],
                        "creator": [
                            {
                                "name": "AveNode2",
                                "namespace": grant_ns,
                                "quantity": quantity
                            }
                        ],
                        "issuer": [
                            { "name": "Any", "namespace": [] }
                        ]
                    }
                }
            ]
        }
    });
    emit_fact(&owner.api, governance_id.clone(), json, true)
        .await
        .unwrap();
    creator
        .api
        .update_subject(governance_id.clone())
        .await
        .unwrap();
    get_subject(&creator.api, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
    (owner, creator, governance_id)
}

#[test(tokio::test)]
// QA-001 NS-01: exact namespace grants create. Baseline proving
// non-empty namespaces work end to end (every other creation test
// uses the root namespace).
async fn test_namespace_exact_grant_creates() {
    let (owner, creator, governance_id) =
        ns_setup_with_creator(json!(["ventas"]), json!("infinity")).await;

    let (subject_id, ..) = create_subject(
        &creator.api,
        governance_id.clone(),
        "Example",
        "ventas",
        true,
    )
    .await
    .unwrap();
    // Committed and readable by both nodes: the creation holds.
    for api in [&owner.api, &creator.api] {
        get_subject(api, subject_id.clone(), None, true)
            .await
            .unwrap();
    }
}

#[test(tokio::test)]
// QA-001 NS-02: parent grant does NOT cover child creation today.
// The intake gate is hierarchical (ancestor grants pass) but the
// creation quota register keys exact namespaces, so building under
// `ventas.europa` with only a `ventas` grant aborts deterministically
// and nothing is applied. Pinned as-is: flipping to hierarchical
// quota must flip this test first.
async fn test_namespace_parent_grant_rejects_child() {
    let (_owner, creator, governance_id) =
        ns_setup_with_creator(json!(["ventas"]), json!("infinity")).await;

    let err = create_subject(
        &creator.api,
        governance_id.clone(),
        "Example",
        "ventas.europa",
        false,
    )
    .await
    .expect_err("parent grant must not cover child creation");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("Is not a Creator"),
        "rejection must come from the quota register, got: {msg}"
    );
    get_subject(&creator.api, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
}

#[test(tokio::test)]
// QA-001 NS-03: child grant never covers the parent. A creator
// holding only `ventas.europa` can not create directly under
// `ventas`: the hierarchical intake gate (`ancestor_or_equal`)
// rejects it synchronously, nothing applied.
async fn test_namespace_child_grant_rejects_parent() {
    let (_owner, creator, governance_id) =
        ns_setup_with_creator(json!(["ventas", "europa"]), json!("infinity"))
            .await;

    let err = create_subject(
        &creator.api,
        governance_id.clone(),
        "Example",
        "ventas",
        false,
    )
    .await
    .expect_err("child grant must not cover the parent");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("has to be a creator"),
        "rejection must come from the hierarchical gate, got: {msg}"
    );
    get_subject(&creator.api, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
}

#[test(tokio::test)]
// QA-001 NS-04: root grant does NOT cover nested creation today.
// Root is an ancestor of everything so the gate passes, but the
// quota register holds only the root key and the nested creation
// aborts deterministically, nothing applied. Same pinning rationale
// as NS-02.
async fn test_namespace_root_grant_rejects_nested() {
    let (_owner, creator, governance_id) =
        ns_setup_with_creator(json!([]), json!("infinity")).await;

    let err = create_subject(
        &creator.api,
        governance_id.clone(),
        "Example",
        "ventas",
        false,
    )
    .await
    .expect_err("root grant must not cover nested creation today");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("Is not a Creator"),
        "rejection must come from the quota register, got: {msg}"
    );
    get_subject(&creator.api, governance_id.clone(), Some(1), true)
        .await
        .unwrap();
}

#[test(tokio::test)]
// QA-001 NS-05: quota counts per exact namespace. One creation
// under `ventas` with quantity 1 commits; the second aborts while
// the first stays committed.
async fn test_namespace_quota_counts_per_namespace() {
    let (_owner, creator, governance_id) =
        ns_setup_with_creator(json!(["ventas"]), json!(1)).await;

    create_subject(
        &creator.api,
        governance_id.clone(),
        "Example",
        "ventas",
        true,
    )
    .await
    .unwrap();
    let err = create_subject(
        &creator.api,
        governance_id.clone(),
        "Example",
        "ventas",
        false,
    )
    .await
    .expect_err("second creation must exceed the quota");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("Maximum number of subjects"),
        "rejection must name the quota, got: {msg}"
    );
}
#[test(tokio::test)]
// Wiping sn and visibility state is strictly worse than any crash
// window: if the boot replay heals them back, it heals any crash
// loss too.
async fn test_reconcile_heals_sn_visibility() {
    use ave_common::bridge::response::{
        TrackerEventVisibilityDB, TrackerEventVisibilityRangeDB,
        TrackerStoredVisibilityDB, TrackerStoredVisibilityRangeDB,
        TrackerVisibilityModeDB,
    };
    use common::assert_tracker_visibility;

    let (mut nodes, mut dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner_governance = nodes[0].api.clone();
    let emit_events = nodes[1].api.clone();

    let governance_id =
        create_and_authorize_governance(&owner_governance, vec![&emit_events])
            .await;

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode2",
                    "key": emit_events.public_key()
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
                                    "quantity": 1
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

    let (subject_id_1, ..) = create_subject(
        &emit_events,
        governance_id.clone(),
        "Example",
        "",
        true,
    )
    .await
    .unwrap();

    for data in [100, 200] {
        let json = json!({
            "ModOne": {
                "data": data,
            }
        });
        let issuer_keys = KeyPair::Ed25519(Ed25519Signer::generate().unwrap());
        emit_fact_signed(
            &emit_events,
            &issuer_keys,
            subject_id_1.clone(),
            json,
            true,
        )
        .await
        .unwrap();
    }

    let assert_visibility = |state: &ave_common::response::SubjectDB| {
        assert_tracker_visibility(
            state,
            TrackerVisibilityModeDB::Full,
            vec![TrackerStoredVisibilityRangeDB {
                from_sn: 0,
                to_sn: None,
                visibility: TrackerStoredVisibilityDB::Full,
            }],
            vec![
                TrackerEventVisibilityRangeDB {
                    from_sn: 0,
                    to_sn: Some(0),
                    visibility: TrackerEventVisibilityDB::NonFact,
                },
                TrackerEventVisibilityRangeDB {
                    from_sn: 1,
                    to_sn: None,
                    visibility: TrackerEventVisibilityDB::Fact {
                        viewpoints: vec![],
                    },
                },
            ],
        )
        .unwrap()
    };

    let state = get_subject(&emit_events, subject_id_1.clone(), Some(2), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 2);
    assert_visibility(&state);

    // Wipe derived state and reboot: the replay must converge back.
    emit_events
        .test_purge_register(governance_id.clone(), "sn")
        .await
        .unwrap();
    emit_events
        .test_purge_register(governance_id.clone(), "witnesses")
        .await
        .unwrap();

    nodes[1].token.cancel();
    join_all(nodes[1].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (new_node, mut new_dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!("/memory/{port}"),
        peers: vec![RoutingNode {
            peer_id: nodes[0].api.peer_id().to_string(),
            address: vec![nodes[0].listen_address.clone()],
        }],
        always_accept: true,
        keys: Some(nodes[1].keys.clone()),
        local_db: Some(dirs[2].path().to_path_buf()),
        ext_db: Some(dirs[3].path().to_path_buf()),
        ..Default::default()
    })
    .await;
    dirs.append(&mut new_dirs);

    let api = new_node.api.clone();
    node_running(&api).await.unwrap();

    // Barrier: a live register read queues behind governance
    // pre_start, so everything below observes post-boot state.
    let evaluators = api
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert!(
        evaluators
            .iter()
            .any(|key| { key.to_string() == owner_governance.public_key() })
    );

    // One more fact after the reboot: its snapshot is built live from
    // the healed registers (never from the pre-reboot ext_db rows),
    // and merged ranges must equal the pre-purge snapshot.
    let json = json!({
        "ModOne": {
            "data": 300,
        }
    });
    let issuer_keys = KeyPair::Ed25519(Ed25519Signer::generate().unwrap());
    emit_fact_signed(&api, &issuer_keys, subject_id_1.clone(), json, true)
        .await
        .unwrap();

    let state = get_subject(&api, subject_id_1.clone(), Some(3), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 3);
    assert_visibility(&state);

    node_running(&api).await.unwrap();
}
#[test(tokio::test)]
// Tracker ownership rotation must survive witnesses loss: after
// wiping the witnesses register and rebooting, visibility heals
// (entry recreated, ranges converged) and the new owner operates.
async fn test_reconcile_heals_tracker_rotation() {
    use ave_common::bridge::response::{
        TrackerEventVisibilityDB, TrackerEventVisibilityRangeDB,
        TrackerStoredVisibilityDB, TrackerStoredVisibilityRangeDB,
        TrackerVisibilityModeDB,
    };
    use common::assert_tracker_visibility;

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

    let json = json!({
        "members": {
            "add": [
                {
                    "name": "AveNode1",
                    "key": future_owner.public_key()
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
                        "AveNode1"
                    ]
                }
            },
            "tracker_schemas": {
                "add": {
                    "issuer": [
                        {
                            "name": "AveNode1",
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
                                }
                            ],
                            "creator": [
                                {
                                    "name": "AveNode1",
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
        },
    });

    emit_fact(&owner_governance, governance_id.clone(), json, true)
        .await
        .unwrap();

    let (subject_id, ..) = create_subject(
        &owner_governance,
        governance_id.clone(),
        "Example",
        "",
        true,
    )
    .await
    .unwrap();

    let json = json!({
        "ModOne": {
            "data": 100,
        }
    });
    emit_fact(&owner_governance, subject_id.clone(), json, true)
        .await
        .unwrap();

    future_owner
        .authorize_governance(
            subject_id.clone(),
            AuthWitness::One(
                PublicKey::from_str(owner_governance.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();

    emit_transfer(
        &owner_governance,
        subject_id.clone(),
        PublicKey::from_str(future_owner.public_key()).unwrap(),
        true,
    )
    .await
    .unwrap();

    future_owner
        .update_subject(subject_id.clone())
        .await
        .unwrap();

    emit_confirm(&future_owner, subject_id.clone(), None, true)
        .await
        .unwrap();

    let state = get_subject(&future_owner, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.owner, future_owner.public_key());

    // Wipe witnesses (visibility + transfer state) and reboot the new
    // owner back into the network: replay recreates the entry and
    // converges visibility.
    future_owner
        .test_purge_register(governance_id.clone(), "witnesses")
        .await
        .unwrap();

    nodes[0].token.cancel();
    join_all(nodes[0].handler.iter_mut()).await;

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (new_node, mut new_dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!("/memory/{port}"),
        peers: vec![RoutingNode {
            peer_id: nodes[1].api.peer_id().to_string(),
            address: vec![nodes[1].listen_address.clone()],
        }],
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
    // pre_start, so the emit below observes post-boot state.
    let owner_key = PublicKey::from_str(owner_governance.public_key()).unwrap();
    let evaluators = api
        .test_gov_evaluators(governance_id.clone())
        .await
        .unwrap();
    assert!(evaluators.contains(&owner_key));

    // The new owner operates: fresh snapshot built live from healed
    // registers, with merged ranges equal to a clean run.
    let json = json!({
        "ModOne": {
            "data": 150,
        }
    });
    emit_fact(&api, subject_id.clone(), json, true)
        .await
        .unwrap();

    let state = get_subject(&api, subject_id.clone(), None, true)
        .await
        .unwrap();
    assert_eq!(state.owner, future_owner.public_key());
    assert_tracker_visibility(
        &state,
        TrackerVisibilityModeDB::Full,
        vec![TrackerStoredVisibilityRangeDB {
            from_sn: 0,
            to_sn: None,
            visibility: TrackerStoredVisibilityDB::Full,
        }],
        vec![
            TrackerEventVisibilityRangeDB {
                from_sn: 0,
                to_sn: Some(0),
                visibility: TrackerEventVisibilityDB::NonFact,
            },
            TrackerEventVisibilityRangeDB {
                from_sn: 1,
                to_sn: Some(1),
                visibility: TrackerEventVisibilityDB::Fact {
                    viewpoints: vec![],
                },
            },
            TrackerEventVisibilityRangeDB {
                from_sn: 2,
                to_sn: Some(3),
                visibility: TrackerEventVisibilityDB::NonFact,
            },
            TrackerEventVisibilityRangeDB {
                from_sn: 4,
                to_sn: None,
                visibility: TrackerEventVisibilityDB::Fact {
                    viewpoints: vec![],
                },
            },
        ],
    )
    .unwrap();

    node_running(&api).await.unwrap();
}

#[test(tokio::test)]
async fn dirty_restart_repairs_projection_gap() {
    // Crash backstop: ledger events persisted but never projected are
    // replayed above max(sn) on dirty boot, plus the state row.
    // Governances heal on boot; trackers heal once lifted.
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{}", port),
        always_accept: true,
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();

    let api = node.api.clone();
    let governance_id = create_and_authorize_governance(&api, vec![]).await;
    emit_fact(
        &api,
        governance_id.clone(),
        example_schema_governance_fact(),
        true,
    )
    .await
    .unwrap();
    let (subject_id, ..) =
        create_subject(&api, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    for i in 1..=2 {
        emit_fact(
            &api,
            subject_id.clone(),
            json!({"ModOne": {"data": i}}),
            true,
        )
        .await
        .unwrap();
    }
    api.get_subject_state(subject_id.clone()).await.unwrap();
    api.get_event_sn(subject_id.clone(), 2).await.unwrap();

    let keys = node.keys.clone();
    let local_db = dirs[0].path().to_path_buf();
    let ext_db = dirs[1].path().to_path_buf();
    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
    drop(node);

    // Simulate the crash cut: projection rows gone, ledger intact.
    {
        let conn =
            rusqlite::Connection::open(ext_db.join("database.db")).unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        for id in [&governance_id, &subject_id] {
            conn.execute(
                "DELETE FROM events WHERE subject_id = ?1",
                rusqlite::params![id.to_string()],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM subjects WHERE subject_id = ?1",
                rusqlite::params![id.to_string()],
            )
            .unwrap();
        }
        conn.execute(
            "DELETE FROM register_govs WHERE governance_id = ?1",
            rusqlite::params![governance_id.to_string()],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM register_subjects WHERE subject_id = ?1",
            rusqlite::params![subject_id.to_string()],
        )
        .unwrap();
    }

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{}", port),
        always_accept: true,
        keys: Some(keys),
        local_db: Some(local_db),
        ext_db: Some(ext_db),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let api = node.api.clone();

    // The governance boots with the node: its gap self-heals.
    api.get_subject_state(governance_id.clone()).await.unwrap();
    api.get_event_sn(governance_id.clone(), 0).await.unwrap();
    api.get_event_sn(governance_id.clone(), 1).await.unwrap();
    assert!(
        api.all_govs(None, 100, 0)
            .await
            .unwrap()
            .iter()
            .any(|gov| gov.governance_id == governance_id.to_string())
    );

    // The tracker stays down until lifted: the hole is still visible...
    assert!(api.get_subject_state(subject_id.clone()).await.is_err());
    // ...and closes once lifted through boot healing.
    api.lift_subject_for_sync(subject_id.clone()).await.unwrap();
    let state = api.get_subject_state(subject_id.clone()).await.unwrap();
    assert_eq!(state.sn, 2);
    api.get_event_sn(subject_id.clone(), 0).await.unwrap();
    api.get_event_sn(subject_id.clone(), 1).await.unwrap();
    api.get_event_sn(subject_id.clone(), 2).await.unwrap();
    assert!(
        api.all_subjs(governance_id.clone(), None, None, 100, 0)
            .await
            .unwrap()
            .iter()
            .any(|sub| sub.subject_id == subject_id.to_string())
    );

    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
}

#[test(tokio::test)]
async fn dirty_restart_repairs_genesis_only_projection() {
    // Caso A del gap de proyección: el journal solo contiene el
    // génesis (sn 0) y no hay watermark. El relleno debe procesar
    // sn 0 en vez de saltar el bucle, y el upsert debe dejar el
    // estado consultable. Sin la corrección, el evento 0 nunca se
    // inserta aunque el estado sí se escriba.
    tokio::time::timeout(Duration::from_secs(120), async {
        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let (mut node, dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!("/memory/{}", port),
            always_accept: true,
            ..Default::default()
        })
        .await;
        node_running(&node.api).await.unwrap();

        let api = node.api.clone();
        let governance_id = create_and_authorize_governance(&api, vec![]).await;
        emit_fact(
            &api,
            governance_id.clone(),
            example_schema_governance_fact(),
            true,
        )
        .await
        .unwrap();
        let (subject_id, ..) =
            create_subject(&api, governance_id.clone(), "Example", "", true)
                .await
                .unwrap();
        api.get_subject_state(subject_id.clone()).await.unwrap();
        api.get_event_sn(subject_id.clone(), 0).await.unwrap();

        let keys = node.keys.clone();
        let local_db = dirs[0].path().to_path_buf();
        let ext_db = dirs[1].path().to_path_buf();
        node.token.cancel();
        join_all(node.handler.iter_mut()).await;
        drop(node);

        // Simulate the crash cut: projection rows gone, ledger intact.
        {
            let conn =
                rusqlite::Connection::open(ext_db.join("database.db")).unwrap();
            conn.busy_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            for id in [&governance_id, &subject_id] {
                conn.execute(
                    "DELETE FROM events WHERE subject_id = ?1",
                    rusqlite::params![id.to_string()],
                )
                .unwrap();
                conn.execute(
                    "DELETE FROM subjects WHERE subject_id = ?1",
                    rusqlite::params![id.to_string()],
                )
                .unwrap();
            }
        }

        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let (mut node, _dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!("/memory/{}", port),
            always_accept: true,
            keys: Some(keys),
            local_db: Some(local_db),
            ext_db: Some(ext_db),
            ..Default::default()
        })
        .await;
        node_running(&node.api).await.unwrap();
        let api = node.api.clone();

        // The tracker stays down until lifted like in the general
        // case; the genesis event must be there afterwards.
        assert!(api.get_subject_state(subject_id.clone()).await.is_err());
        api.lift_subject_for_sync(subject_id.clone()).await.unwrap();
        let state = api.get_subject_state(subject_id.clone()).await.unwrap();
        assert_eq!(state.sn, 0);
        api.get_event_sn(subject_id.clone(), 0).await.unwrap();

        node.token.cancel();
        join_all(node.handler.iter_mut()).await;
    })
    .await
    .expect("test overran its 120s budget");
}

#[test(tokio::test)]
async fn dirty_restart_refreshes_stale_subject_state() {
    // Caso B del gap de proyección: los eventos están al día pero la
    // fila de estado falta o está atrasada. Sin eventos nuevos que
    // copiar, la reparación debe refrescar el estado igualmente en
    // vez de volver antes por tener el tip ya cubierto.
    tokio::time::timeout(Duration::from_secs(120), async {
        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let (mut node, dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!("/memory/{}", port),
            always_accept: true,
            ..Default::default()
        })
        .await;
        node_running(&node.api).await.unwrap();

        let api = node.api.clone();
        let governance_id = create_and_authorize_governance(&api, vec![]).await;
        emit_fact(
            &api,
            governance_id.clone(),
            example_schema_governance_fact(),
            true,
        )
        .await
        .unwrap();
        let (subject_id, ..) =
            create_subject(&api, governance_id.clone(), "Example", "", true)
                .await
                .unwrap();
        for i in 1..=2 {
            emit_fact(
                &api,
                subject_id.clone(),
                json!({"ModOne": {"data": i}}),
                true,
            )
            .await
            .unwrap();
        }
        api.get_subject_state(subject_id.clone()).await.unwrap();
        api.get_event_sn(subject_id.clone(), 2).await.unwrap();

        let keys = node.keys.clone();
        let local_db = dirs[0].path().to_path_buf();
        let ext_db = dirs[1].path().to_path_buf();
        node.token.cancel();
        join_all(node.handler.iter_mut()).await;
        drop(node);

        // Simulate the crash cut: events intact, state rows gone.
        {
            let conn =
                rusqlite::Connection::open(ext_db.join("database.db")).unwrap();
            conn.busy_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            for id in [&governance_id, &subject_id] {
                conn.execute(
                    "DELETE FROM subjects WHERE subject_id = ?1",
                    rusqlite::params![id.to_string()],
                )
                .unwrap();
            }
        }

        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let (mut node, _dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!("/memory/{}", port),
            always_accept: true,
            keys: Some(keys),
            local_db: Some(local_db),
            ext_db: Some(ext_db),
            ..Default::default()
        })
        .await;
        node_running(&node.api).await.unwrap();
        let api = node.api.clone();

        // The governance heals at boot: no new events, state back.
        let state = api.get_subject_state(governance_id.clone()).await.unwrap();
        assert_eq!(state.sn, 1);

        // The tracker heals once lifted, with its history untouched.
        assert!(api.get_subject_state(subject_id.clone()).await.is_err());
        api.lift_subject_for_sync(subject_id.clone()).await.unwrap();
        let state = api.get_subject_state(subject_id.clone()).await.unwrap();
        assert_eq!(state.sn, 2);
        api.get_event_sn(subject_id.clone(), 0).await.unwrap();
        api.get_event_sn(subject_id.clone(), 1).await.unwrap();
        api.get_event_sn(subject_id.clone(), 2).await.unwrap();

        node.token.cancel();
        join_all(node.handler.iter_mut()).await;
    })
    .await
    .expect("test overran its 120s budget");
}

// Handover a espejo degradado con resync: el espejo que tiene
// el fact en opaco no puede aceptar; patron del nodo (restart
// safe-mode, delete, reboot, fetch) y luego confirm + EOL.
// Presupuesto de 60s: si el resync se atasca, falla en vez de
// colgar la suite.
#[test(tokio::test)]
async fn test_tracker_resync_degraded_mirror_confirm_eol() {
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
        let (mut node3, mut new_dirs) = create_node(CreateNodeConfig {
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

        let owner = node1.api.clone();
        let follower = node2.api.clone();
        let mirror = node3.api.clone();
        let owner_key = PublicKey::from_str(owner.public_key()).unwrap();

        let governance_id =
            create_and_authorize_governance(&owner, vec![&follower, &mirror])
                .await;

        // sn1: miembros + schema Example (A) + testigos.
        let json = json!({
            "members": {"add": [
                {"name": "AveNode2", "key": follower.public_key()},
                {"name": "AveNode3", "key": node3.api.public_key()},
            ]},
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
                "viewpoints": ["agua", "basura"],
            }]},
            "roles": {
                "governance": {"add": {"witness": ["AveNode2", "AveNode3"]}},
            },
        });
        emit_fact(&owner, governance_id.clone(), json, true).await.unwrap();
        let state =
            get_subject(&owner, governance_id.clone(), Some(1), true)
                .await
                .unwrap();
        let gov = governance_properties(state.properties);
        assert_eq!(gov.version, 1);

        // sn2: roles (espejo miembro + creator + witness).
        let json = json!({
            "roles": {"schema": [{
                "schema_id": "Example",
                "add": {
                    "evaluator": [{"name": "Owner", "namespace": []}],
                    "validator": [{"name": "Owner", "namespace": []}],
                    "creator": [
                        {"name": "Owner", "namespace": [], "quantity": "infinity",
                         "witnesses": [
                            {"name": "AveNode2", "viewpoints": ["agua"]},
                            {"name": "AveNode3", "viewpoints": ["basura"]},
                        ]},
                        {"name": "AveNode2", "namespace": [], "quantity": "infinity"},
                        {"name": "AveNode3", "namespace": [], "quantity": "infinity"},
                    ],
                    "issuer": [
                        {"name": "Owner", "namespace": []},
                        {"name": "AveNode2", "namespace": []},
                        {"name": "AveNode3", "namespace": []},
                    ],
                    "witness": [
                        {"name": "AveNode2", "namespace": []},
                        {"name": "AveNode3", "namespace": []},
                    ],
                },
            }]},
        });
        emit_fact(&owner, governance_id.clone(), json, true).await.unwrap();
        let state =
            get_subject(&owner, governance_id.clone(), Some(2), true)
                .await
                .unwrap();
        let gov = governance_properties(state.properties);
        assert_eq!(gov.version, 2);

        // Tracker del owner + fact full; el espejo (basura)
        // sincroniza. AveNode2 tambien autoriza (testigo).
        let (tracker_id, ..) =
            create_subject(&owner, governance_id.clone(), "Example", "", true)
                .await
                .unwrap();
        emit_fact(&owner, tracker_id.clone(), json!({"ModOne": {"data": 1}}), true)
            .await
            .unwrap();
        let _ = get_subject(&owner, tracker_id.clone(), Some(1), true)
            .await
            .unwrap();
        mirror
            .authorize_governance(
                tracker_id.clone(),
                AuthWitness::One(owner_key.clone()),
            )
            .await
            .unwrap();
        mirror.update_subject(tracker_id.clone()).await.unwrap();
        let _ = get_subject(&mirror, tracker_id.clone(), Some(1), true)
            .await
            .unwrap();
        follower
            .authorize_governance(
                tracker_id.clone(),
                AuthWitness::One(owner_key.clone()),
            )
            .await
            .unwrap();

        // Fact con viewpoint agua: el espejo (basura) lo ve opaco.
        emit_fact_viewpoints(
            &owner,
            tracker_id.clone(),
            json!({"ModOne": {"data": 2}}),
            BTreeSet::from(["agua".to_owned()]),
            true,
        )
        .await
        .unwrap();
        let _ = get_subject(&owner, tracker_id.clone(), Some(2), true)
            .await
            .unwrap();
        let mirror_events =
            get_events(&mirror, tracker_id.clone(), 3, true).await.unwrap();
        let mirror_agua = mirror_events
            .iter()
            .find(|event| event.sn == 2)
            .expect("mirror must hold sn 2");
        assert_tracker_fact_opaque(&mirror_agua.event, &["agua"])
            .expect("unheld agua fact mirrors opaque");

        // Transfer al espejo degradado y resync: restart
        // safe-mode, delete local, reboot, fetch copia full.
        let mirror_key = PublicKey::from_str(mirror.public_key()).unwrap();
        emit_transfer(&owner, tracker_id.clone(), mirror_key, true)
            .await
            .unwrap();
        let _ = get_subject(&owner, tracker_id.clone(), Some(3), true)
            .await
            .unwrap();
        let _ = get_subject(&mirror, tracker_id.clone(), Some(3), true)
            .await
            .unwrap();

        let mirror_keys = node3.keys.clone();
        let mirror_db = dirs[4].path().to_path_buf();
        node3.token.cancel();
        join_all(node3.handler.iter_mut()).await;
        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let (safe_node, mut safe_dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!("/memory/{port}"),
            peers: vec![],
            always_accept: true,
            local_db: Some(mirror_db.clone()),
            keys: Some(mirror_keys.clone()),
            safe_mode: true,
            ..Default::default()
        })
        .await;
        dirs.append(&mut safe_dirs);
        node_running(&safe_node.api).await.unwrap();
        safe_node.api.delete_subject(tracker_id.clone()).await.unwrap();
        let mut safe_node = safe_node;
        safe_node.token.cancel();
        join_all(safe_node.handler.iter_mut()).await;
        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let (new_node2, mut new_dirs) = create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!("/memory/{port}"),
            peers: vec![RoutingNode {
                peer_id: node1.api.peer_id().to_string(),
                address: vec![node1.listen_address.clone()],
            }],
            always_accept: true,
            local_db: Some(mirror_db),
            keys: Some(mirror_keys),
            safe_mode: false,
            ..Default::default()
        })
        .await;
        dirs.append(&mut new_dirs);
        node_running(&new_node2.api).await.unwrap();
        node3 = new_node2;
        let mirror = node3.api.clone();
        mirror
            .authorize_governance(
                tracker_id.clone(),
                AuthWitness::One(owner_key.clone()),
            )
            .await
            .unwrap();
        mirror.update_subject(tracker_id.clone()).await.unwrap();
        for _ in 0..3 {
            match get_subject(&mirror, tracker_id.clone(), Some(3), true).await
            {
                Ok(_) => break,
                Err(_) => {
                    mirror.update_subject(tracker_id.clone()).await.unwrap();
                }
            }
        }
        let _ = get_subject(&mirror, tracker_id.clone(), Some(3), true)
            .await
            .unwrap();

        // Con copia full ya acepta: confirm + EOL.
        emit_confirm(&mirror, tracker_id.clone(), None, true).await.unwrap();
        let _ = get_subject(&mirror, tracker_id.clone(), Some(4), true)
            .await
            .unwrap();
        emit_eol(&mirror, tracker_id.clone(), true).await.unwrap();
        let _ = get_subject(&mirror, tracker_id.clone(), Some(5), true)
            .await
            .unwrap();
        assert!(
            owner.get_pending_transfers(1000, 0).await.unwrap().is_empty()
        );
        assert!(
            mirror.get_pending_transfers(1000, 0).await.unwrap().is_empty()
        );

        node_running(&node1.api).await.unwrap();
        node_running(&node2.api).await.unwrap();
        node_running(&node3.api).await.unwrap();
    })
    .await
    .expect("test overran its 60s budget");
}

#[test(tokio::test)]
// Fact firmado por una clave ajena (ni miembro ni issuer):
// se rechaza o aborta sin commitear; el siguiente fact
// legitimo avanza. Presupuesto de 60s.
async fn test_tracker_rogue_signature_aborts_without_commit() {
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

        // sn1: miembro + schema Example + testigo.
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

        // sn2: roles (issuer Owner).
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

        // Tracker + fact legitimo (sn1).
        let (tracker_id, ..) =
            create_subject(&owner, governance_id.clone(), "Example", "", true)
                .await
                .unwrap();
        emit_fact(&owner, tracker_id.clone(), json!({"ModOne": {"data": 1}}), true)
            .await
            .unwrap();
        let _ = get_subject(&owner, tracker_id.clone(), Some(1), true)
            .await
            .unwrap();

        // Fact firmado por un ajeno: rechazo en intake o abort,
        // nunca commit.
        let rogue_keys = KeyPair::Ed25519(Ed25519Signer::generate().unwrap());
        let rogue = emit_fact_signed(
            &owner,
            &rogue_keys,
            tracker_id.clone(),
            json!({"ModOne": {"data": 100}}),
            false,
        )
        .await;
        if let Ok(request_id) = rogue {
            wait_request_state(
                &owner,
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
                get_abort_request(&owner, tracker_id.clone(), request_id)
                    .await
                    .unwrap();
            assert_eq!(aborts.events.len(), 1);
        }

        // El sn no avanzo y el fact legitimo commitea sn2.
        let state = get_subject(&owner, tracker_id.clone(), Some(1), true)
            .await
            .unwrap();
        assert_eq!(state.sn, 1);
        emit_fact(&owner, tracker_id.clone(), json!({"ModOne": {"data": 2}}), true)
            .await
            .unwrap();
        let state = get_subject(&owner, tracker_id.clone(), Some(2), true)
            .await
            .unwrap();
        assert_eq!(state.properties, json!({"one": 2, "two": 0, "three": 0}));

        node_running(&owner).await.unwrap();
        node_running(&witness).await.unwrap();
    })
    .await
    .expect("test overran its 60s budget");
}

#[test(tokio::test)]
async fn tracker_sink_replay_pages_past_sync_batches() {
    // The sink-events replay must walk the whole ledger up to the
    // requested tip instead of stopping at the first sync batch: a
    // collector that trusts the page flag alone returns the first
    // batch with has_more=false, and a follow-up page from beyond
    // that batch comes back empty although events exist.
    tokio::time::timeout(Duration::from_secs(60), async {
        let (nodes, _dirs) =
            create_nodes_and_connections(CreateNodesAndConnectionsConfig {
                bootstrap: vec![vec![]],
                addressable: vec![vec![0], vec![0]],
                always_accept: true,
                ledger_batch_size: Some(5),
                ..Default::default()
            })
            .await;

        let owner = nodes[0].api.clone();
        let creator = nodes[1].api.clone();

        let governance_id =
            create_and_authorize_governance(&owner, vec![&creator]).await;

        // AveNode2 joins as member, creator and witness; the schema
        // evaluates with the Owner role like the other suites.
        let json = json!({
            "members": {
                "add": [
                    {
                        "name": "AveNode2",
                        "key": creator.public_key()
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

        emit_fact(&owner, governance_id.clone(), json, true)
            .await
            .unwrap();

        let (subject_id, ..) = create_subject(
            &creator,
            governance_id.clone(),
            "Example",
            "",
            true,
        )
        .await
        .unwrap();

        let _state = get_subject(&creator, subject_id.clone(), Some(0), true)
            .await
            .unwrap();

        // Ten async facts plus a final sync one flush the queue:
        // sn 1..=11, twelve events counting the create.
        for i in 0..10 {
            emit_fact(
                &creator,
                subject_id.clone(),
                json!({"ModOne": {"data": i}}),
                false,
            )
            .await
            .unwrap();
        }
        emit_fact(
            &creator,
            subject_id.clone(),
            json!({"ModOne": {"data": 99}}),
            true,
        )
        .await
        .unwrap();

        let state = get_subject(&creator, subject_id.clone(), Some(11), true)
            .await
            .unwrap();
        assert_eq!(state.sn, 11);

        // Full history in one page even though it spans three sync
        // batches (5 + 5 + 2): all 12 events, nothing more.
        let page = owner
            .get_sink_events(
                subject_id.clone(),
                SinkEventsQuery {
                    from_sn: Some(0),
                    to_sn: None,
                    limit: Some(100),
                },
            )
            .await
            .unwrap();
        assert_eq!(page.events.len(), 12);
        assert!(!page.has_more);
        assert!(page.next_sn.is_none());

        // A tail page starting past the first batch is not empty.
        let page = owner
            .get_sink_events(
                subject_id.clone(),
                SinkEventsQuery {
                    from_sn: Some(6),
                    to_sn: None,
                    limit: Some(100),
                },
            )
            .await
            .unwrap();
        assert_eq!(page.events.len(), 6);
        assert!(matches!(
            page.events[0].payload,
            DataToSinkEvent::FactFull { sn: 6, .. }
        ));
        assert!(!page.has_more);

        // A short limit reports continuation instead of a false end.
        let page = owner
            .get_sink_events(
                subject_id.clone(),
                SinkEventsQuery {
                    from_sn: Some(0),
                    to_sn: None,
                    limit: Some(5),
                },
            )
            .await
            .unwrap();
        assert_eq!(page.events.len(), 5);
        assert!(page.has_more);
        assert_eq!(page.next_sn, Some(5));

        node_running(&owner).await.unwrap();
        node_running(&creator).await.unwrap();
    })
    .await
    .expect("test overran its 60s budget");
}

/// Test 44: visibility replay must be idempotent per sn.
///
/// The live path records visibility per event; boot reconcile
/// re-sends the tail. `SnRegister` and the visibility ranges live in
/// different journals, so a crash between the two derived writes
/// leaves the sn map behind the ranges. The replay then re-sends an
/// older sn whose value differs from the recorded tail, and the
/// append-only range builder must ignore the stale write instead of
/// closing the newer range with `end < start` and appending
/// duplicates out of order (the queries assume ordered,
/// non-overlapping ranges with `from_sn <= to_sn`).
///
/// Setup: Owner + Witness, schema `Example` with viewpoints
/// `["agua", "basura"]`, no grants anywhere (stored visibility toggles
/// Full→None, event visibility toggles `Fact({basura})`→`Fact({agua})`).
///
/// Sequence:
/// 1. Owner creates tracker `S1`; emits SN 1..4 with `["basura"]`.
///    Witness syncs SN 0..4.
/// 2. Owner emits SN 5 with `["agua"]`. Witness syncs SN 0..5.
/// 3. Control: live ranges are ordered
///    `stored [(0, 0, Full), (1, None, None)]`,
///    `events [(0, 0, NonFact), (1, 4, Fact({basura})), (5, None, Fact({agua}))]`.
/// 4. Shut down; the store flushes the sn snapshot. Replace it
///    with the SN-4 state (same Borsh layout the store uses):
///    recovery loads the sn map at SN 4 while the tracker journal
///    and the visibility ranges still cover SN 5 — the crash
///    window. Fail loudly if the snapshot row is missing instead
///    of staging a vacuous restart.
/// 5. Restart and lift the tracker: boot reconcile replays from SN 4
///    and re-sends SN 4's values against the recorded B-from-5 tail.
/// 6. Read back both range vectors.
///
/// Expected: identical to the live vectors. Without the stale-sn
/// guard the replay closes B-from-5 with end 3 and appends A-from-4,
/// leaving starts `[0, 5, 4, 5]` and a `(5, 3)` range.
#[test(tokio::test)]
async fn reconcile_visibility_replay_ignores_stale_sn() {
    let (mut nodes, mut dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            ephemeral: vec![],
            always_accept: true,
            ..Default::default()
        })
        .await;

    let owner = nodes.remove(0);
    let mut witness = nodes.remove(0);

    let _owner_dirs: Vec<_> = dirs.drain(0..2).collect();
    let mut witness_dirs: Vec<_> = dirs.drain(0..2).collect();

    let governance_id =
        create_and_authorize_governance(&owner.api, vec![&witness.api]).await;
    emit_fact(
        &owner.api,
        governance_id.clone(),
        governance_with_viewpoints_fact(witness.api.public_key()),
        true,
    )
    .await
    .unwrap();

    let (subject_id, _) =
        create_subject(&owner.api, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();

    // SN 1..4 with ["basura"] (event visibility A), SN 5 with
    // ["agua"] (event visibility B). Single gov version throughout.
    // The witness is ungranted for both, so it stores everything
    // opaque (stored visibility None after the create).
    for data in [10, 20, 30, 40] {
        emit_fact_viewpoints(
            &owner.api,
            subject_id.clone(),
            json!({"ModOne": {"data": data}}),
            BTreeSet::from(["basura".to_owned()]),
            true,
        )
        .await
        .unwrap();
    }
    get_subject(&witness.api, subject_id.clone(), Some(4), true)
        .await
        .unwrap();

    // SN 5 with ["agua"]. Witness journals SN 0..5.
    emit_fact_viewpoints(
        &owner.api,
        subject_id.clone(),
        json!({"ModOne": {"data": 50}}),
        BTreeSet::from(["agua".to_owned()]),
        true,
    )
    .await
    .unwrap();
    get_subject(&witness.api, subject_id.clone(), Some(5), true)
        .await
        .unwrap();

    // Control: live ranges are ordered and sane in both worlds.
    let (stored_live, events_live) = witness
        .api
        .test_get_tracker_visibility(governance_id.clone(), subject_id.clone())
        .await
        .unwrap();
    assert_eq!(
        stored_live,
        vec![
            (0, Some(0), "Full".to_owned()),
            (1, None, "None".to_owned())
        ],
        "live stored ranges must be sane, got {stored_live:?}"
    );
    assert_eq!(
        events_live,
        vec![
            (0, Some(0), "NonFact".to_owned()),
            (1, Some(4), "Fact({\"basura\"})".to_owned()),
            (5, None, "Fact({\"agua\"})".to_owned()),
        ],
        "live event ranges must be sane, got {events_live:?}"
    );

    // Crash window: the sn map loses SN 5 while the journal and the
    // visibility ranges still cover it. The store only flushes a
    // snapshot on shutdown, so replace the flushed snapshot with the
    // SN-4 state (same Borsh layout the store itself uses):
    // recovery then loads `{v1:4}` with the journal intact.
    // Fail loudly on unexpected row counts instead of staging a
    // vacuous restart.
    let witness_keys = witness.keys.clone();
    let witness_local_db = witness_dirs[0].path().to_path_buf();
    let witness_ext_db = witness_dirs[1].path().to_path_buf();
    witness.token.cancel();
    join_all(witness.handler.iter_mut()).await;
    {
        use ave_core::model::common::CeilingMap;
        use std::collections::HashMap;

        #[derive(borsh::BorshSerialize)]
        struct SnRegMirror {
            register: HashMap<
                ave_common::identity::DigestIdentifier,
                CeilingMap<u64>,
            >,
        }

        let gov_prefix = governance_id.to_string();
        let mut versions = CeilingMap::new();
        versions.insert(1, 4);
        let mut register = HashMap::new();
        register.insert(subject_id.clone(), versions);
        // Mirror the store's current snapshot envelope so recovery loads
        // this map directly at the snapshot's coverage counter instead of
        // replaying the SnRegister journal; only the map content is
        // rolled back to SN4. The envelope is: magic, state version,
        // coverage counter, then the Borsh-encoded (state, counter) pair.
        const STORE_RECORD_MAGIC: &[u8] = b"AVE\x01";
        const SNAPSHOT_STATE_VERSION: u32 = 1;
        let conn =
            rusqlite::Connection::open(witness_local_db.join("database.db"))
                .unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let existing: Vec<u8> = conn
            .query_row(
                "SELECT value FROM sn_register_states WHERE prefix = ?1",
                rusqlite::params![&gov_prefix],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            existing.len() >= 16 && existing.starts_with(STORE_RECORD_MAGIC),
            "existing sn snapshot must use the versioned envelope"
        );
        let counter = u64::from_le_bytes(existing[8..16].try_into().unwrap());
        let payload =
            borsh::to_vec(&(SnRegMirror { register }, counter)).unwrap();
        let mut blob = Vec::with_capacity(8 + 8 + payload.len());
        blob.extend_from_slice(STORE_RECORD_MAGIC);
        blob.extend_from_slice(&SNAPSHOT_STATE_VERSION.to_le_bytes());
        blob.extend_from_slice(&counter.to_le_bytes());
        blob.extend_from_slice(&payload);
        let updated = conn
            .execute(
                "UPDATE sn_register_states SET value = ?1 WHERE prefix = ?2",
                rusqlite::params![blob, gov_prefix],
            )
            .unwrap();
        assert_eq!(
            updated, 1,
            "exactly one sn snapshot row must exist, updated {updated}"
        );
    }

    // Restart with the SN-4 snapshot in place. Boot reconcile
    // replays from SN 4 and re-sends SN 4's values against the
    // recorded B-from-5 tail.
    let witness_port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut witness, mut witness_dirs2) =
        create_node(crate::common::sink_setup::restart_config_with_peers(
            witness_keys,
            witness_local_db,
            witness_ext_db,
            format!("/memory/{}", witness_port),
            vec![],
            vec![],
        ))
        .await;
    witness_dirs.append(&mut witness_dirs2);
    node_running(&witness.api).await.unwrap();
    // Force the tracker boot: projections are intact, so nothing
    // would lift it on its own and boot reconcile would never run.
    witness
        .api
        .lift_subject_for_sync(subject_id.clone())
        .await
        .unwrap();
    get_subject(&witness.api, subject_id.clone(), Some(5), true)
        .await
        .unwrap();

    // The replayed ranges must match the live ones: the stale SN 4
    // resend is ignored instead of corrupting the B-from-5 tail.
    let (stored, events) = witness
        .api
        .test_get_tracker_visibility(governance_id.clone(), subject_id.clone())
        .await
        .unwrap();
    assert_eq!(
        stored,
        vec![
            (0, Some(0), "Full".to_owned()),
            (1, None, "None".to_owned())
        ],
        "reconcile must not corrupt stored ranges, got {stored:?}"
    );
    assert_eq!(
        events,
        vec![
            (0, Some(0), "NonFact".to_owned()),
            (1, Some(4), "Fact({\"basura\"})".to_owned()),
            (5, None, "Fact({\"agua\"})".to_owned()),
        ],
        "reconcile must not corrupt event ranges, got {events:?}"
    );

    witness.token.cancel();
    join_all(witness.handler.iter_mut()).await;
}

/// Bounded wait shared by the reconcile page-boundary tests below:
/// every fallible await carries a finite budget and fails with
/// context instead of spinning forever. These tests must pass or
/// fail, never hang.
async fn must<T, E: std::fmt::Debug>(
    fut: impl std::future::Future<Output = Result<T, E>>,
    secs: u64,
    what: &str,
) -> T {
    match tokio::time::timeout(Duration::from_secs(secs), fut).await {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => panic!("{what} failed: {error:?}"),
        Err(_) => panic!("{what} timed out"),
    }
}

/// Page size driving the boundary tests below. Production runs
/// 256; these tests override it per node (see `reconcile_page`) so
/// every boundary below lands within tens of events instead of
/// hundreds. The cursor property under test is page-size agnostic.
const PAGE: u64 = 16;

struct BoundaryBase {
    nodes: Vec<NodeData>,
    dirs: Vec<tempfile::TempDir>,
    owner: ave_core::Api,
    emitter: ave_core::Api,
    governance_id: DigestIdentifier,
    carol_key: PublicKey,
    carol_signer: Ed25519Signer,
}

/// Two nodes plus a governance naming an emitter and carol, with the
/// emitter synced: the starting point of every page-boundary test.
async fn boundary_base() -> BoundaryBase {
    let (nodes, dirs) = tokio::time::timeout(
        Duration::from_secs(120),
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0]],
            always_accept: true,
            reconcile_page: Some(PAGE),
            ..Default::default()
        }),
    )
    .await
    .expect("create test nodes");
    let owner = nodes[0].api.clone();
    let emitter = nodes[1].api.clone();

    // Freeze background tracker pulls on the emitter: every event
    // below is committed locally, so the ledgers under test never
    // gain a synced suffix that would move the page boundaries.
    for api in [&emitter] {
        must(
            api.test_install_fault(FaultRule {
                direction: FaultDirection::Outbound,
                message: FaultMessage::TrackerSyncReq,
                peer: None,
                remaining: None,
                action: FaultAction::Drop,
            }),
            60,
            "install tracker-sync drop",
        )
        .await;
    }

    let carol_signer = Ed25519Signer::generate().unwrap();
    let carol_key = PublicKey::new(
        ave_common::identity::keys::DSAlgorithm::Ed25519,
        carol_signer.public_key_bytes(),
    )
    .unwrap();

    let governance_id = tokio::time::timeout(
        Duration::from_secs(180),
        create_and_authorize_governance(&owner, vec![&emitter]),
    )
    .await
    .expect("create and authorize governance");
    must(
        emit_fact(
            &owner,
            governance_id.clone(),
            json!({
                "members": {
                    "add": [
                        {"name": "Emitter", "key": emitter.public_key()},
                        {"name": "Carol", "key": carol_key.to_string()},
                    ]
                },
                "schemas": {
                    "add": [
                        {
                            "id": "Example",
                            "contract": EXAMPLE_CONTRACT,
                            "initial_value": {"one": 0, "two": 0, "three": 0}
                        }
                    ]
                },
                "roles": {
                    "governance": {"add": {"witness": ["Emitter"]}},
                    "schema": [
                        {
                            "schema_id": "Example",
                            "add": {
                                "evaluator": [{"name": "Owner", "namespace": []}],
                                "validator": [{"name": "Owner", "namespace": []}],
                                "witness": [{"name": "Owner", "namespace": []}],
                                "creator": [
                                    {
                                        "name": "Emitter",
                                        "namespace": [],
                                        "quantity": "infinity"
                                    },
                                    {
                                        "name": "Carol",
                                        "namespace": [],
                                        "quantity": "infinity"
                                    }
                                ],
                                "issuer": [
                                    {"name": "Owner", "namespace": []},
                                    {"name": "Emitter", "namespace": []},
                                    {"name": "Carol", "namespace": []}
                                ]
                            }
                        }
                    ]
                }
            }),
            true,
        ),
        180,
        "governance setup fact",
    )
    .await;
    must(
        emitter.update_subject(governance_id.clone()),
        90,
        "emitter syncs governance",
    )
    .await;
    BoundaryBase {
        nodes,
        dirs,
        owner,
        emitter,
        governance_id,
        carol_key,
        carol_signer,
    }
}

/// One boundary-straddling chain: the emitter fires a full page of
/// facts, transfers at the page boundary, carol confirms and emits
/// the tail as the new owner. Facts burst-submit while commits land
/// in the background (the `test_300_events` pattern): sequential
/// submits keep the SN order the page layout depends on.
async fn transfer_chain(
    emitter: ave_core::Api,
    carol: ave_core::Api,
    carol_key: PublicKey,
    governance_id: DigestIdentifier,
    total: u64,
) -> DigestIdentifier {
    let (subject_id, _) = must(
        create_subject(&emitter, governance_id.clone(), "Example", "", true),
        120,
        "create subject",
    )
    .await;
    for sn in 1..PAGE {
        let request = EventRequest::Fact(FactRequest {
            subject_id: subject_id.clone(),
            payload: ValueWrapper(json!({"ModOne": {"data": sn}})),
            viewpoints: Default::default(),
        });
        must(emitter.own_request(request), 60, "submit fact").await;
    }
    must(
        get_subject(&emitter, subject_id.clone(), Some(PAGE - 1), true),
        150,
        "prefix applied before transfer",
    )
    .await;
    must(
        emit_transfer(&emitter, subject_id.clone(), carol_key.clone(), true),
        180,
        "transfer commits",
    )
    .await;
    // Carol takes the prefix as a first copy instead of a pull: she
    // only needs it to confirm the transfer.
    let prefix = must(
        emitter.test_get_tracker_ledger(subject_id.clone(), PAGE),
        60,
        "read prefix for carol",
    )
    .await;
    assert_eq!(prefix.len(), (PAGE + 1) as usize);
    must(
        carol.test_ensure_distributor(subject_id.clone()),
        60,
        "ensure carol distributor",
    )
    .await;
    must(
        carol.test_inject_inbound(
            NetworkMessage::new(
                ComunicateInfo {
                    request_id: String::new(),
                    version: 0,
                    receiver: PublicKey::from_str(carol.public_key()).unwrap(),
                    receiver_actor: "/user/node/distributor".to_owned(),
                },
                ActorMessage::DistributionLedgerRes {
                    ledger: prefix,
                    is_all: true,
                    transfer_event: None,
                    expected_governance_id: None,
                },
            ),
            &PublicKey::from_str(emitter.public_key()).unwrap(),
        ),
        60,
        "inject prefix into carol",
    )
    .await;
    must(
        get_subject(&carol, subject_id.clone(), Some(PAGE), true),
        150,
        "carol applies injected prefix",
    )
    .await;
    must(
        emit_confirm(&carol, subject_id.clone(), None, true),
        180,
        "confirm commits",
    )
    .await;
    // The confirm may arrive with newer events already synced behind
    // it; only the tip below is exact.
    must(
        emit_fact(
            &carol,
            subject_id.clone(),
            json!({"ModOne": {"data": -1}}),
            true,
        ),
        180,
        "carol fact commits",
    )
    .await;
    for sn in (PAGE + 3)..total {
        let request = EventRequest::Fact(FactRequest {
            subject_id: subject_id.clone(),
            payload: ValueWrapper(json!({"ModOne": {"data": sn}})),
            viewpoints: Default::default(),
        });
        must(carol.own_request(request), 60, "submit fact").await;
    }
    subject_id
}

/// Reconcile page-boundary replay for short ledgers: genesis only
/// and the single/two-page sizes around the page. Facts
/// burst-submit while commits land in the background (the
/// `test_300_events` pattern); sequential submits keep the SN order
/// the page layout depends on.
async fn small_replay(totals: &[u64]) {
    let BoundaryBase {
        mut nodes,
        mut dirs,
        owner,
        emitter,
        governance_id,
        ..
    } = boundary_base().await;

    let mut subjects: Vec<(DigestIdentifier, u64)> = Vec::new();
    for &total in totals {
        let (subject_id, _) = must(
            create_subject(
                &emitter,
                governance_id.clone(),
                "Example",
                "",
                true,
            ),
            120,
            "create subject",
        )
        .await;
        for sn in 1..total {
            let request = EventRequest::Fact(FactRequest {
                subject_id: subject_id.clone(),
                payload: ValueWrapper(json!({"ModOne": {"data": sn}})),
                viewpoints: Default::default(),
            });
            must(emitter.own_request(request), 60, "submit fact").await;
        }
        subjects.push((subject_id, total));
    }

    for (subject_id, total) in &subjects {
        must(
            get_subject(&emitter, subject_id.clone(), Some(total - 1), true),
            150,
            "emitter reaches its tip",
        )
        .await;
    }

    // Wipe every derived write and reboot on the same stores: the
    // replay must walk each page exactly once.
    must(
        emitter.test_purge_register(governance_id.clone(), "sn"),
        60,
        "purge sn register",
    )
    .await;
    must(
        emitter.test_purge_register(governance_id.clone(), "witnesses"),
        60,
        "purge witnesses register",
    )
    .await;

    nodes[1].token.cancel();
    tokio::time::timeout(
        Duration::from_secs(90),
        join_all(nodes[1].handler.iter_mut()),
    )
    .await
    .expect("emitter node shuts down");

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut new_node, mut new_dirs) = tokio::time::timeout(
        Duration::from_secs(180),
        create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!("/memory/{port}"),
            peers: vec![RoutingNode {
                peer_id: nodes[0].api.peer_id().to_string(),
                address: vec![nodes[0].listen_address.clone()],
            }],
            always_accept: true,
            keys: Some(nodes[1].keys.clone()),
            local_db: Some(dirs[2].path().to_path_buf()),
            ext_db: Some(dirs[3].path().to_path_buf()),
            reconcile_page: Some(PAGE),
            ..Default::default()
        }),
    )
    .await
    .expect("reboot emitter node");
    dirs.append(&mut new_dirs);

    let api = new_node.api.clone();
    must(node_running(&api), 60, "rebooted node runs").await;

    // Barrier: a live register read queues behind governance
    // pre_start, so everything below observes post-boot state.
    let evaluators = must(
        api.test_gov_evaluators(governance_id.clone()),
        60,
        "read evaluators after reboot",
    )
    .await;
    assert!(
        evaluators
            .iter()
            .any(|key| { key.to_string() == owner.public_key() })
    );

    // Exact replay sizes: PAGE + 1 events walk PAGE + 1 entries,
    // never PAGE + 2; single and exact pages never re-read their
    // frontier. Trackers
    // boot on first access, so touch each ledger first (which starts
    // its boot reconcile) and then poll for the report.
    for (subject_id, total) in &subjects {
        let expected = (*total).min(PAGE + 1);
        let _ = must(
            api.test_get_tracker_ledger(subject_id.clone(), expected - 1),
            60,
            "touch ledger to start boot reconcile",
        )
        .await;
    }
    for (subject_id, total) in &subjects {
        let expected = (*total).min(PAGE + 1);
        let (seen, resent) = {
            let start = Instant::now();
            loop {
                let (s, r) = must(
                    api.test_tracker_reconcile_report(subject_id.clone()),
                    60,
                    "read reconcile report",
                )
                .await;
                if s == expected {
                    break (s, r);
                }
                assert!(
                    start.elapsed() < Duration::from_secs(90),
                    "reconcile stuck at {s}/{expected} for subject with {total} events"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        assert_eq!(
            seen, expected,
            "subject with {total} events must walk exactly {expected} entries here"
        );
        assert!(
            resent > 0,
            "the replay must resend derived writes for {total} events"
        );
    }

    nodes[0].token.cancel();
    new_node.token.cancel();
    tokio::time::timeout(
        Duration::from_secs(90),
        join_all(
            nodes[0]
                .handler
                .iter_mut()
                .chain(new_node.handler.iter_mut()),
        ),
    )
    .await
    .expect("nodes shut down");
    drop(nodes);
    drop(dirs);
    drop(new_node);
    drop(new_dirs);
}

/// Genesis only and the short single page: the cursor-exclusivity
/// property above, walked exactly once after wipe and reboot.
#[test(tokio::test)]
async fn tracker_reconcile_page_boundary_genesis_and_short() {
    small_replay(&[1, 15]).await;
}

/// The exact single page: same property at the page boundary.
#[test(tokio::test)]
async fn tracker_reconcile_page_boundary_exact_page() {
    small_replay(&[16]).await;
}

/// The first two-page ledger: same property across the boundary.
#[test(tokio::test)]
async fn tracker_reconcile_page_boundary_two_pages() {
    small_replay(&[17]).await;
}

/// Reconcile replay for one multi-page ledger with a transfer and
/// its confirm straddling the first page boundary at SN PAGE/PAGE
/// + 1: the emitter keeps the prefix, carol owns the tail, and both
/// replays must walk each entry exactly once.
async fn transfer_replay(total: u64) {
    let BoundaryBase {
        mut nodes,
        mut dirs,
        owner,
        emitter,
        governance_id,
        carol_key,
        carol_signer,
    } = boundary_base().await;

    // A second node holds the pending side of the boundary
    // transfer below: it confirms it, then keeps emitting the tail
    // as the new owner.
    let carol_port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut carol_node, mut carol_dirs) = tokio::time::timeout(
        Duration::from_secs(120),
        create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!("/memory/{carol_port}"),
            peers: vec![RoutingNode {
                peer_id: nodes[0].api.peer_id().to_string(),
                address: vec![nodes[0].listen_address.clone()],
            }],
            always_accept: true,
            keys: Some(KeyPair::Ed25519(carol_signer.clone())),
            reconcile_page: Some(PAGE),
            ..Default::default()
        }),
    )
    .await
    .expect("create carol node");
    dirs.append(&mut carol_dirs);
    let carol = carol_node.api.clone();
    must(node_running(&carol), 60, "carol node runs").await;
    for api in [&carol] {
        for message in [
            FaultMessage::TrackerSyncReq,
            FaultMessage::DistributionLastEventReq,
        ] {
            must(
                api.test_install_fault(FaultRule {
                    direction: FaultDirection::Outbound,
                    message,
                    // Only the emitter must never observe carol's tail:
                    // anything else keeps flowing so requests complete.
                    peer: Some(
                        PublicKey::from_str(emitter.public_key()).unwrap(),
                    ),
                    remaining: None,
                    action: FaultAction::Drop,
                }),
                60,
                "install carol drop",
            )
            .await;
        }
    }
    must(
        carol.authorize_governance(
            governance_id.clone(),
            AuthWitness::Many(vec![
                PublicKey::from_str(owner.public_key()).unwrap(),
                PublicKey::from_str(emitter.public_key()).unwrap(),
            ]),
        ),
        60,
        "carol authorizes governance",
    )
    .await;
    must(
        carol.update_subject(governance_id.clone()),
        90,
        "carol syncs governance",
    )
    .await;
    must(
        get_subject(&carol, governance_id.clone(), None, true),
        90,
        "carol observes governance",
    )
    .await;

    // Subjects sized at the multi-page limits with a transfer and
    // its confirm straddling the first page boundary at SN PAGE /
    // PAGE + 1.
    // The two chains are independent, so they build concurrently
    // while each chain submits sequentially.
    let subject_id = transfer_chain(
        emitter.clone(),
        carol.clone(),
        carol_key.clone(),
        governance_id.clone(),
        total,
    )
    .await;
    let subjects = vec![(subject_id, total)];
    for (subject_id, total) in &subjects {
        // The emitter only holds its own prefix: the transferred
        // subject stops at the transfer SN (PAGE) here.
        let tip = (total - 1).min(PAGE);
        must(
            get_subject(&emitter, subject_id.clone(), Some(tip), true),
            150,
            "emitter reaches its tip",
        )
        .await;
    }
    // The tail belongs to carol now: wait for her tip too.
    for (subject_id, total) in &subjects {
        let tip = total.saturating_sub(1);
        must(
            get_subject(&carol, subject_id.clone(), Some(tip), true),
            150,
            "carol reaches her tip",
        )
        .await;
    }

    // Wipe every derived write and reboot on the same stores: the
    // replay must walk each page exactly once.
    must(
        emitter.test_purge_register(governance_id.clone(), "sn"),
        60,
        "purge sn register",
    )
    .await;
    must(
        emitter.test_purge_register(governance_id.clone(), "witnesses"),
        60,
        "purge witnesses register",
    )
    .await;

    nodes[1].token.cancel();
    tokio::time::timeout(
        Duration::from_secs(90),
        join_all(nodes[1].handler.iter_mut()),
    )
    .await
    .expect("emitter node shuts down");

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut new_node, mut new_dirs) = tokio::time::timeout(
        Duration::from_secs(180),
        create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!("/memory/{port}"),
            peers: vec![RoutingNode {
                peer_id: nodes[0].api.peer_id().to_string(),
                address: vec![nodes[0].listen_address.clone()],
            }],
            always_accept: true,
            keys: Some(nodes[1].keys.clone()),
            local_db: Some(dirs[2].path().to_path_buf()),
            ext_db: Some(dirs[3].path().to_path_buf()),
            reconcile_page: Some(PAGE),
            ..Default::default()
        }),
    )
    .await
    .expect("reboot emitter node");
    dirs.append(&mut new_dirs);

    let api = new_node.api.clone();
    must(node_running(&api), 60, "rebooted node runs").await;

    // Barrier: a live register read queues behind governance
    // pre_start, so everything below observes post-boot state.
    let evaluators = must(
        api.test_gov_evaluators(governance_id.clone()),
        60,
        "read evaluators after reboot",
    )
    .await;
    assert!(
        evaluators
            .iter()
            .any(|key| { key.to_string() == owner.public_key() })
    );

    // Exact replay sizes: PAGE + 1 events walk PAGE + 1 entries,
    // never PAGE + 2; single and exact pages never re-read their
    // frontier. Trackers
    // boot on first access, so touch each ledger first (which starts
    // its boot reconcile) and then poll for the report. This node
    // only holds the prefix its own commits wrote: the transferred
    // subjects stop at the transfer SN 256 here.
    for (subject_id, total) in &subjects {
        let expected = (*total).min(PAGE + 1);
        let _ = must(
            api.test_get_tracker_ledger(subject_id.clone(), expected - 1),
            60,
            "touch ledger to start boot reconcile",
        )
        .await;
    }
    for (subject_id, total) in &subjects {
        let expected = (*total).min(PAGE + 1);
        let (seen, resent) = {
            let start = Instant::now();
            loop {
                let (s, r) = must(
                    api.test_tracker_reconcile_report(subject_id.clone()),
                    60,
                    "read reconcile report",
                )
                .await;
                if s == expected {
                    break (s, r);
                }
                assert!(
                    start.elapsed() < Duration::from_secs(90),
                    "reconcile stuck at {s}/{expected} for subject with {total} events"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        assert_eq!(
            seen, expected,
            "subject with {total} events must walk exactly {expected} entries here"
        );
        assert!(
            resent > 0,
            "the replay must resend derived writes for {total} events"
        );
    }

    // Ownership pending converges on the emitter side: the
    // transfer straddling the first page boundary stays pending
    // for carol here.
    for (subject_id, _) in &subjects {
        let (owner_now, pending, _, _) = must(
            api.test_witnesses_ownership(&governance_id, subject_id.clone()),
            60,
            "ownership must be readable after reconcile",
        )
        .await;
        assert_eq!(
            owner_now,
            Some(PublicKey::from_str(emitter.public_key()).unwrap()),
            "no ownership rotation may appear here"
        );
        assert_eq!(
            pending,
            Some(carol_key.clone()),
            "the boundary transfer stays pending here"
        );
    }

    // Carol reboots on her own stores as well: her replay must walk
    // all 32/33 entries exactly once, with ownership and pending
    // converged after the confirm.
    must(
        carol.test_purge_register(governance_id.clone(), "sn"),
        60,
        "purge carol sn register",
    )
    .await;
    must(
        carol.test_purge_register(governance_id.clone(), "witnesses"),
        60,
        "purge carol witnesses register",
    )
    .await;
    carol_node.token.cancel();
    tokio::time::timeout(
        Duration::from_secs(90),
        join_all(carol_node.handler.iter_mut()),
    )
    .await
    .expect("carol node shuts down");
    let carol_port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut carol_new_node, mut carol_new_dirs) = tokio::time::timeout(
        Duration::from_secs(180),
        create_node(CreateNodeConfig {
            node_type: NodeType::Addressable,
            listen_address: format!("/memory/{carol_port}"),
            peers: vec![RoutingNode {
                peer_id: nodes[0].api.peer_id().to_string(),
                address: vec![nodes[0].listen_address.clone()],
            }],
            always_accept: true,
            keys: Some(KeyPair::Ed25519(carol_signer)),
            local_db: Some(dirs[4].path().to_path_buf()),
            ext_db: Some(dirs[5].path().to_path_buf()),
            reconcile_page: Some(PAGE),
            ..Default::default()
        }),
    )
    .await
    .expect("reboot carol node");
    dirs.append(&mut carol_new_dirs);
    let carol_api = carol_new_node.api.clone();
    must(node_running(&carol_api), 60, "rebooted carol runs").await;
    let carol_evaluators = must(
        carol_api.test_gov_evaluators(governance_id.clone()),
        60,
        "read evaluators after carol reboot",
    )
    .await;
    assert!(
        carol_evaluators
            .iter()
            .any(|key| { key.to_string() == owner.public_key() })
    );
    for (subject_id, total) in &subjects {
        let _ = must(
            carol_api.test_get_tracker_ledger(subject_id.clone(), total - 1),
            60,
            "touch carol ledger to start boot reconcile",
        )
        .await;
    }
    for (subject_id, total) in &subjects {
        let (seen, resent) = {
            let start = Instant::now();
            loop {
                let (s, r) = must(
                    carol_api.test_tracker_reconcile_report(subject_id.clone()),
                    60,
                    "read carol reconcile report",
                )
                .await;
                if s == *total {
                    break (s, r);
                }
                assert!(
                    start.elapsed() < Duration::from_secs(90),
                    "carol reconcile stuck at {s}/{total}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        assert_eq!(seen, *total, "carol must walk exactly {total} entries");
        assert!(
            resent > 0,
            "the replay must resend derived writes for {total} events"
        );
        let (owner_now, pending, _, _) = must(
            carol_api
                .test_witnesses_ownership(&governance_id, subject_id.clone()),
            60,
            "ownership must be readable after reconcile",
        )
        .await;
        assert_eq!(
            owner_now,
            Some(carol_key.clone()),
            "the confirmed transfer stays applied"
        );
        assert_eq!(
            pending, None,
            "no pending transfer may remain after confirm"
        );
    }

    nodes[0].token.cancel();
    new_node.token.cancel();
    carol_new_node.token.cancel();
    tokio::time::timeout(
        Duration::from_secs(90),
        join_all(
            nodes[0]
                .handler
                .iter_mut()
                .chain(new_node.handler.iter_mut())
                .chain(carol_new_node.handler.iter_mut()),
        ),
    )
    .await
    .expect("nodes shut down");
    drop(nodes);
    drop(dirs);
    drop(new_node);
    drop(new_dirs);
    drop(carol_new_node);
}

/// Three pages with the transfer straddling the first boundary:
/// the emitter replays its 17-entry prefix, carol replays all 32.
#[test(tokio::test)]
async fn tracker_reconcile_page_boundary_transfer_32() {
    transfer_replay(32).await;
}

/// Same as above with one more tail event: 33 entries on carol.
#[test(tokio::test)]
async fn tracker_reconcile_page_boundary_transfer_33() {
    transfer_replay(33).await;
}

/// A manual distribution of a successful transfer reaches its new
/// owner even when the owner witnesses nothing: that copy is what
/// lets the pending owner learn and confirm it. A new owner that
/// already witnesses is contacted once, never twice. A failed
/// transfer adds nobody and opens no access.
#[test(tokio::test)]
async fn manual_transfer_distribution_includes_pending_owner() {
    let (mut nodes, dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let alice = nodes[1].api.clone();
    let carol = nodes[2].api.clone();
    let dave = nodes[3].api.clone();
    let carol_key = PublicKey::from_str(carol.public_key()).unwrap();
    let dave_key = PublicKey::from_str(dave.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&alice]).await;
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": { "add": [
                {"name": "Alice", "key": alice.public_key()},
                {"name": "Carol", "key": carol.public_key()},
                {"name": "Dave", "key": dave.public_key()},
            ]},
            "schemas": { "add": [
                {
                    "id": "Example",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {"one": 0, "two": 0, "three": 0}
                }
            ]},
            "roles": {
                "governance": {"add": {"witness": ["Alice"]}},
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [{"name": "Owner", "namespace": []}],
                        "validator": [{"name": "Owner", "namespace": []}],
                        "witness": [{"name": "Dave", "namespace": []}],
                        "creator": [
                            {"name": "Alice", "namespace": [], "quantity": "infinity"},
                            {"name": "Carol", "namespace": [], "quantity": "infinity"},
                            {"name": "Dave", "namespace": [], "quantity": "infinity"}
                        ],
                        "issuer": [{"name": "Alice", "namespace": []}]
                    }
                }]
            }
        }),
        true,
    )
    .await
    .unwrap();
    for api in [&carol, &dave] {
        api.authorize_governance(
            governance_id.clone(),
            AuthWitness::One(PublicKey::from_str(owner.public_key()).unwrap()),
        )
        .await
        .unwrap();
    }
    for api in [&alice, &carol, &dave] {
        api.update_subject(governance_id.clone()).await.unwrap();
        get_subject(api, governance_id.clone(), None, true)
            .await
            .unwrap();
    }

    // Silence automatic pushes from Alice so every delivery below
    // is manual, never ambient gossip.
    for target in [&carol, &dave] {
        let peer = PublicKey::from_str(target.public_key()).unwrap();
        for message in [
            FaultMessage::DistributionLedgerRes,
            FaultMessage::DistributionLastEventReq,
        ] {
            alice
                .test_install_fault(FaultRule {
                    direction: FaultDirection::Outbound,
                    message,
                    peer: Some(peer.clone()),
                    remaining: None,
                    action: FaultAction::Drop,
                })
                .await
                .unwrap();
        }
    }

    // Main: transfer to Carol, who witnesses nothing. Without the
    // new-owner entry she would never receive the transfer.
    let (subject_id, _) =
        create_subject(&alice, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &alice,
        subject_id.clone(),
        json!({"ModOne": {"data": 1}}),
        true,
    )
    .await
    .unwrap();
    emit_transfer(&alice, subject_id.clone(), carol_key.clone(), true)
        .await
        .unwrap();
    get_subject(&alice, subject_id.clone(), Some(2), true)
        .await
        .unwrap();
    assert!(
        carol.get_subject_state(subject_id.clone()).await.is_err(),
        "silenced pushes must not deliver the transfer by another path"
    );
    // Automatic attempts end while faults are up; clearing now lets
    // only the manual plan below deliver.
    alice.test_clear_faults().await.unwrap();
    alice.manual_distribution(subject_id.clone()).await.unwrap();
    get_subject(&carol, subject_id.clone(), Some(2), true)
        .await
        .unwrap();
    emit_confirm(&carol, subject_id.clone(), None, true)
        .await
        .unwrap();
    get_subject(&alice, subject_id.clone(), Some(3), true)
        .await
        .unwrap();

    // Duplicate guard: transfer to Dave, who already witnesses. The
    // plan merges witness and new-owner into one entry, so Dave
    // receives exactly one copy of each event. Silence automatic
    // pushes again so the manual plan is what delivers.
    for target in [&dave] {
        let peer = PublicKey::from_str(target.public_key()).unwrap();
        for message in [
            FaultMessage::DistributionLedgerRes,
            FaultMessage::DistributionLastEventReq,
        ] {
            alice
                .test_install_fault(FaultRule {
                    direction: FaultDirection::Outbound,
                    message,
                    peer: Some(peer.clone()),
                    remaining: None,
                    action: FaultAction::Drop,
                })
                .await
                .unwrap();
        }
    }
    let (subject_w, _) =
        create_subject(&alice, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &alice,
        subject_w.clone(),
        json!({"ModOne": {"data": 2}}),
        true,
    )
    .await
    .unwrap();
    emit_transfer(&alice, subject_w.clone(), dave_key.clone(), true)
        .await
        .unwrap();
    get_subject(&alice, subject_w.clone(), Some(2), true)
        .await
        .unwrap();
    assert!(
        dave.get_subject_state(subject_w.clone()).await.is_err(),
        "silenced pushes must not deliver by another path"
    );
    alice.test_clear_faults().await.unwrap();
    alice.manual_distribution(subject_w.clone()).await.unwrap();
    get_subject(&dave, subject_w.clone(), Some(2), true)
        .await
        .unwrap();
    let events = dave
        .test_get_tracker_ledger(subject_w.clone(), 2)
        .await
        .unwrap();
    assert_eq!(
        events.len(),
        3,
        "witness plus new-owner must merge into a single delivery"
    );

    // Negative: a failed transfer adds nobody and opens no access.
    // Transfer to a stranger with no creator grant fails evaluation
    // and commits as a failed event; Carol is neither witness nor
    // new owner here, so neither automatic nor manual plans reach her.
    let stranger_signer = Ed25519Signer::generate().unwrap();
    let stranger_key = PublicKey::new(
        ave_common::identity::keys::DSAlgorithm::Ed25519,
        stranger_signer.public_key_bytes(),
    )
    .unwrap();
    let (subject_f, _) =
        create_subject(&alice, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &alice,
        subject_f.clone(),
        json!({"ModOne": {"data": 3}}),
        true,
    )
    .await
    .unwrap();
    emit_transfer(&alice, subject_f.clone(), stranger_key.clone(), false)
        .await
        .unwrap();
    get_subject(&alice, subject_f.clone(), Some(2), true)
        .await
        .unwrap();
    alice.manual_distribution(subject_f.clone()).await.unwrap();
    // Poll: failed transfer adds nobody, so Carol never sees the subject.
    // No fixed wait for the plan to terminate: the plan excludes the
    // stranger, so no push exists to Carol; stability over a bounded
    // window proves no delayed gossip, not an assumed termination.
    {
        let start = tokio::time::Instant::now();
        loop {
            assert!(
                carol.get_subject_state(subject_f.clone()).await.is_err(),
                "failed transfer never delivers"
            );
            assert!(
                carol
                    .test_get_tracker_ledger(subject_f.clone(), 10)
                    .await
                    .unwrap_or_default()
                    .is_empty(),
                "no journal"
            );
            if start.elapsed() > Duration::from_secs(2) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    assert!(
        carol.get_subject_state(subject_f.clone()).await.is_err(),
        "a failed transfer must not deliver its new owner by manual plan"
    );

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
    drop(nodes);
    drop(dirs);
}

/// Transport encodes once at the origin and reuses those bytes end
/// to end: the intermediary forwards without re-encoding, faults run
/// before the single encode, and nothing bypasses into a fallback
/// encode on the normal path.
#[test(tokio::test)]
async fn transport_single_encode_reused_end_to_end() {
    let (mut nodes, dirs) =
        create_nodes_and_connections(CreateNodesAndConnectionsConfig {
            bootstrap: vec![vec![]],
            addressable: vec![vec![0], vec![0]],
            always_accept: true,
            ..Default::default()
        })
        .await;
    let owner = nodes[0].api.clone();
    let alice = nodes[1].api.clone();
    let bob = nodes[2].api.clone();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&alice]).await;
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": { "add": [
                {"name": "Alice", "key": alice.public_key()},
                {"name": "Bob", "key": bob.public_key()},
            ]},
            "schemas": { "add": [
                {
                    "id": "Example",
                    "contract": EXAMPLE_CONTRACT,
                    "initial_value": {"one": 0, "two": 0, "three": 0}
                }
            ]},
            "roles": {
                "governance": {"add": {"witness": ["Alice"]}},
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [{"name": "Owner", "namespace": []}],
                        "validator": [{"name": "Owner", "namespace": []}],
                        "witness": [{"name": "Bob", "namespace": []}],
                        "creator": [
                            {"name": "Alice", "namespace": [], "quantity": "infinity"},
                            {"name": "Bob", "namespace": [], "quantity": "infinity"}
                        ],
                        "issuer": [{"name": "Alice", "namespace": []}, {"name": "Bob", "namespace": []}]
                    }
                }]
            }
        }),
        true,
    )
    .await
    .unwrap();
    for api in [&alice, &bob] {
        api.authorize_governance(
            governance_id.clone(),
            AuthWitness::One(PublicKey::from_str(owner.public_key()).unwrap()),
        )
        .await
        .unwrap();
        api.update_subject(governance_id.clone()).await.unwrap();
        get_subject(api, governance_id.clone(), None, true)
            .await
            .unwrap();
    }

    let (subject_id, _) =
        create_subject(&alice, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &alice,
        subject_id.clone(),
        json!({"ModOne": {"data": 1}}),
        true,
    )
    .await
    .unwrap();
    // A larger batch from the owner still encodes once per message
    // at the origin; Bob witnesses and receives it automatically.
    for i in 2..5 {
        emit_fact(
            &alice,
            subject_id.clone(),
            json!({"ModOne": {"data": i}}),
            true,
        )
        .await
        .unwrap();
    }
    get_subject(&alice, subject_id.clone(), Some(4), true)
        .await
        .unwrap();
    get_subject(&bob, subject_id.clone(), Some(4), true)
        .await
        .unwrap();
    let bob_key = PublicKey::from_str(bob.public_key()).unwrap();
    emit_transfer(&alice, subject_id.clone(), bob_key.clone(), true)
        .await
        .unwrap();
    get_subject(&alice, subject_id.clone(), Some(5), true)
        .await
        .unwrap();
    get_subject(&bob, subject_id.clone(), Some(5), true)
        .await
        .unwrap();

    // Normal traffic reuses the origin encoding: the intermediaries
    // forward it instead of falling back to a second encode.
    let (afwd, afb) = alice.test_encode_stats().await.unwrap();
    let (bfwd, bfb) = bob.test_encode_stats().await.unwrap();
    assert!(
        afwd + bfwd > 0,
        "normal traffic must forward origin encodings"
    );
    assert_eq!(
        (afb, bfb),
        (0, 0),
        "nothing may bypass into a fallback encode on the normal path"
    );

    // Bob confirms and becomes owner; further batches keep reusing
    // the single origin encoding.
    emit_confirm(&bob, subject_id.clone(), None, true)
        .await
        .unwrap();
    get_subject(&bob, subject_id.clone(), Some(6), true)
        .await
        .unwrap();
    get_subject(&alice, subject_id.clone(), Some(6), true)
        .await
        .unwrap();
    let (fwd_before, _) = bob.test_encode_stats().await.unwrap();
    emit_fact(
        &bob,
        subject_id.clone(),
        json!({"ModOne": {"data": 7}}),
        true,
    )
    .await
    .unwrap();
    get_subject(&bob, subject_id.clone(), Some(7), true)
        .await
        .unwrap();
    let (fwd_after, fb_after) = bob.test_encode_stats().await.unwrap();
    assert!(
        fwd_after > fwd_before,
        "a larger batch must keep forwarding origin encodings"
    );
    assert_eq!(fb_after, 0, "large batches must not fall back either");

    // Faults run before the single encode: a dropped message is
    // never encoded, and the next message still encodes once.
    // Dropped for Alice only; Bob's own SN is unaffected.
    let alice_key = PublicKey::from_str(alice.public_key()).unwrap();
    bob.test_install_fault(FaultRule {
        direction: FaultDirection::Outbound,
        message: FaultMessage::DistributionLedgerRes,
        peer: Some(alice_key.clone()),
        remaining: Some(1),
        action: FaultAction::Drop,
    })
    .await
    .unwrap();
    let (fwd_pre_drop, _) = bob.test_encode_stats().await.unwrap();
    emit_fact(
        &bob,
        subject_id.clone(),
        json!({"ModOne": {"data": 8}}),
        true,
    )
    .await
    .unwrap();
    get_subject(&bob, subject_id.clone(), Some(8), true)
        .await
        .unwrap();
    let (fwd_post_drop, fb_post_drop) = bob.test_encode_stats().await.unwrap();
    assert_eq!(
        fb_post_drop, 0,
        "faulted sends must not fall back to a second encode"
    );
    assert!(
        fwd_post_drop >= fwd_pre_drop,
        "counters must never go backwards across faults"
    );
    bob.test_clear_faults().await.unwrap();

    for node in nodes.iter_mut() {
        node.token.cancel();
    }
    join_all(nodes.iter_mut().flat_map(|node| node.handler.iter_mut())).await;
    drop(nodes);
    drop(dirs);
}

/// Dirty boot replays derived ownership writes lost below the tip
/// markers: missing or stale owner projections and consumed proofs
/// force a genesis walk, pending stays intact, and future proofs only
/// replay the tail. Replay sizes and both ownership projections are
/// pinned at every crash cut.
#[test(tokio::test)]
async fn reconcile_replays_ownership_writes_behind_visibility_tip() {
    let local_dir = tempfile::tempdir().unwrap();
    let ext_dir = tempfile::tempdir().unwrap();
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _node_dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let api = node.api.clone();
    let owner_key = PublicKey::from_str(api.public_key()).unwrap();

    let alice_keys = KeyPair::Ed25519(Ed25519Signer::generate().unwrap());
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut alice, _alice_dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!("/memory/{port}"),
        peers: vec![RoutingNode {
            peer_id: api.peer_id().to_string(),
            address: vec![node.listen_address.clone()],
        }],
        always_accept: true,
        keys: Some(alice_keys),
        ..Default::default()
    })
    .await;
    node_running(&alice.api).await.unwrap();

    let bob_keys = KeyPair::Ed25519(Ed25519Signer::generate().unwrap());
    let bob_pubkey = bob_keys.public_key();
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut bob, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!("/memory/{port}"),
        peers: vec![RoutingNode {
            peer_id: api.peer_id().to_string(),
            address: vec![node.listen_address.clone()],
        }],
        always_accept: true,
        keys: Some(bob_keys),
        local_db: Some(local_dir.path().to_path_buf()),
        ext_db: Some(ext_dir.path().to_path_buf()),
        ..Default::default()
    })
    .await;
    node_running(&bob.api).await.unwrap();

    let governance_id =
        create_and_authorize_governance(&api, vec![&alice.api, &bob.api]).await;
    emit_fact(
        &api,
        governance_id.clone(),
        example_schema_governance_fact(),
        true,
    )
    .await
    .unwrap();
    emit_fact(
        &api,
        governance_id.clone(),
        json!({
            "members": {"add": [
                {"name": "Alice", "key": alice.api.public_key()},
                {"name": "Bob", "key": bob.api.public_key()},
            ]},
            "roles": {
                "governance": {"add": {"witness": ["Alice", "Bob"]}},
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "creator": [
                            {"name": "Alice", "namespace": [], "quantity": "infinity", "witnesses": []},
                            {"name": "Bob", "namespace": [], "quantity": "infinity", "witnesses": []},
                        ],
                        "issuer": [
                            {"name": "Alice", "namespace": []},
                            {"name": "Bob", "namespace": []},
                        ],
                    },
                }],
            },
        }),
        true,
    )
    .await
    .unwrap();
    for peer in [&alice.api, &bob.api] {
        peer.authorize_governance(
            governance_id.clone(),
            AuthWitness::One(owner_key.clone()),
        )
        .await
        .unwrap();
        peer.update_subject(governance_id.clone()).await.unwrap();
    }
    get_subject(&alice.api, governance_id.clone(), Some(2), true)
        .await
        .unwrap();
    let alice_api = alice.api.clone();
    let (subject_id, _) =
        create_subject(&alice_api, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &alice_api,
        subject_id.clone(),
        json!({"ModOne": {"data": 1}}),
        true,
    )
    .await
    .unwrap();
    emit_transfer(&alice_api, subject_id.clone(), bob_pubkey.clone(), true)
        .await
        .unwrap();
    bob.api
        .authorize_governance(
            subject_id.clone(),
            AuthWitness::One(
                PublicKey::from_str(alice.api.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();
    bob.api.update_subject(subject_id.clone()).await.unwrap();
    get_subject(&bob.api, subject_id.clone(), Some(2), true)
        .await
        .unwrap();
    emit_confirm(&bob.api, subject_id.clone(), None, true)
        .await
        .unwrap();
    alice_api
        .authorize_governance(
            subject_id.clone(),
            AuthWitness::One(
                PublicKey::from_str(bob.api.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();
    alice_api.update_subject(subject_id.clone()).await.unwrap();
    get_subject(&alice_api, subject_id.clone(), Some(3), true)
        .await
        .unwrap();
    emit_fact(
        &bob.api,
        subject_id.clone(),
        json!({"ModOne": {"data": 2}}),
        true,
    )
    .await
    .unwrap();
    get_subject(&bob.api, subject_id.clone(), Some(4), true)
        .await
        .unwrap();
    let bob_api = bob.api.clone();
    assert!(
        bob_api
            .test_has_subject_entry(governance_id.clone(), subject_id.clone())
            .await
            .unwrap()
    );

    // Exact crash cut: the register entry is absent and a consumed
    // proof remains stale while visibility and sn markers sit at tip.
    bob_api
        .test_delete_subject_register_entry(
            governance_id.clone(),
            subject_id.clone(),
        )
        .await
        .unwrap();
    bob_api
        .test_record_legacy_verified_transfer(
            &governance_id,
            subject_id.clone(),
            2,
            PublicKey::from_str(alice.api.public_key()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        bob_api
            .test_get_verified_transfer_sn(&governance_id, subject_id.clone())
            .await
            .unwrap()
            .map(|(sn, _)| sn),
        Some(2),
        "the stale proof must be recorded before the reboot"
    );
    assert!(
        !bob_api
            .test_has_subject_entry(governance_id.clone(), subject_id.clone())
            .await
            .unwrap()
    );

    let keys = bob.keys.clone();
    let local_db = local_dir.path().to_path_buf();
    let ext_db = ext_dir.path().to_path_buf();
    bob.token.cancel();
    join_all(bob.handler.iter_mut()).await;
    drop(bob);

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut bob2, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!("/memory/{port}"),
        peers: vec![RoutingNode {
            peer_id: api.peer_id().to_string(),
            address: vec![node.listen_address.clone()],
        }],
        always_accept: true,
        keys: Some(keys),
        local_db: Some(local_db),
        ext_db: Some(ext_db),
        ..Default::default()
    })
    .await;
    node_running(&bob2.api).await.unwrap();
    let api2 = bob2.api.clone();
    api2.lift_subject_for_sync(subject_id.clone())
        .await
        .unwrap();
    get_subject(&api2, subject_id.clone(), Some(4), true)
        .await
        .unwrap();

    // Both derives healed, the stale proof consumed, no duplication.
    assert!(
        api2.test_has_subject_entry(governance_id.clone(), subject_id.clone())
            .await
            .unwrap()
    );
    assert_eq!(
        api2.test_get_verified_transfer_sn(&governance_id, subject_id.clone())
            .await
            .unwrap(),
        None,
        "the consumed proof must not survive the replay"
    );
    let (seen, resent) = api2
        .test_tracker_reconcile_report(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(seen, 5, "a diverged boot replays every ledger event");
    assert_eq!(
        resent, 15,
        "replay must resend exactly the derives, including the Node entry"
    );

    // A later fact sits above Confirm. Move only the derived ownership
    // projections back to Alice: presence checks still see a subject,
    // but Node and the owner-keyed register both describe the old reign.
    let alice_pubkey = PublicKey::from_str(alice.api.public_key()).unwrap();
    api2.test_move_ownership_projection(
        governance_id.clone(),
        subject_id.clone(),
        alice_pubkey,
        ave_common::SchemaType::Type("Example".to_owned()),
        String::new(),
        2,
    )
    .await
    .unwrap();
    assert_eq!(
        api2.test_ownership_projection(
            governance_id.clone(),
            subject_id.clone(),
            bob_pubkey.clone(),
            ave_common::SchemaType::Type("Example".to_owned()),
            String::new(),
        )
        .await
        .unwrap(),
        (false, None, false),
        "the crash cut must leave both ownership projections stale"
    );

    let keys = bob2.keys.clone();
    let local_db = local_dir.path().to_path_buf();
    let ext_db = ext_dir.path().to_path_buf();
    bob2.token.cancel();
    join_all(bob2.handler.iter_mut()).await;
    drop(bob2);

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut bob3, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!("/memory/{port}"),
        peers: vec![RoutingNode {
            peer_id: api.peer_id().to_string(),
            address: vec![node.listen_address.clone()],
        }],
        always_accept: true,
        keys: Some(keys),
        local_db: Some(local_db),
        ext_db: Some(ext_db),
        ..Default::default()
    })
    .await;
    node_running(&bob3.api).await.unwrap();
    let api3 = bob3.api.clone();
    api3.lift_subject_for_sync(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(
        api3.test_ownership_projection(
            governance_id.clone(),
            subject_id.clone(),
            bob_pubkey.clone(),
            ave_common::SchemaType::Type("Example".to_owned()),
            String::new(),
        )
        .await
        .unwrap(),
        (true, None, true),
        "a full replay must restore the confirmed owner in both projections"
    );
    let (seen, _) = api3
        .test_tracker_reconcile_report(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(
        seen, 5,
        "stale ownership below the tip needs genesis replay"
    );

    // A pending tip must not hide a missing Create/Confirm projection.
    // Delete only the register entry while Node has the right pending
    // owner; reconciliation still has to walk from genesis.
    emit_transfer(&api3, subject_id.clone(), owner_key.clone(), true)
        .await
        .unwrap();
    get_subject(&api3, subject_id.clone(), Some(5), true)
        .await
        .unwrap();
    api3.test_delete_subject_register_entry(
        governance_id.clone(),
        subject_id.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        api3.test_ownership_projection(
            governance_id.clone(),
            subject_id.clone(),
            bob_pubkey.clone(),
            ave_common::SchemaType::Type("Example".to_owned()),
            String::new(),
        )
        .await
        .unwrap(),
        (true, Some(false), false),
        "pending ownership must not hide the missing register entry"
    );

    let keys = bob3.keys.clone();
    let local_db = local_dir.path().to_path_buf();
    let ext_db = ext_dir.path().to_path_buf();
    bob3.token.cancel();
    join_all(bob3.handler.iter_mut()).await;
    drop(bob3);

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut bob4, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!("/memory/{port}"),
        peers: vec![RoutingNode {
            peer_id: api.peer_id().to_string(),
            address: vec![node.listen_address.clone()],
        }],
        always_accept: true,
        keys: Some(keys),
        local_db: Some(local_db),
        ext_db: Some(ext_db),
        ..Default::default()
    })
    .await;
    node_running(&bob4.api).await.unwrap();
    let api4 = bob4.api.clone();
    api4.lift_subject_for_sync(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(
        api4.test_ownership_projection(
            governance_id.clone(),
            subject_id.clone(),
            bob_pubkey.clone(),
            ave_common::SchemaType::Type("Example".to_owned()),
            String::new(),
        )
        .await
        .unwrap(),
        (true, Some(false), true),
        "the replay must restore the register without losing pending"
    );
    let (seen, _) = api4
        .test_tracker_reconcile_report(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(
        seen, 6,
        "a missing entry below pending needs genesis replay"
    );

    // Close the transfer, then leave a valid proof for a future
    // transfer above the local tip. It is not consumed and must not
    // force repeated full replays nor be removed by reconciliation.
    api.authorize_governance(
        subject_id.clone(),
        AuthWitness::One(bob_pubkey.clone()),
    )
    .await
    .unwrap();
    api.update_subject(subject_id.clone()).await.unwrap();
    get_subject(&api, subject_id.clone(), Some(5), true)
        .await
        .unwrap();
    emit_confirm(&api, subject_id.clone(), None, true)
        .await
        .unwrap();
    api4.authorize_governance(
        subject_id.clone(),
        AuthWitness::One(owner_key.clone()),
    )
    .await
    .unwrap();
    api4.update_subject(subject_id.clone()).await.unwrap();
    get_subject(&api4, subject_id.clone(), Some(6), true)
        .await
        .unwrap();
    api4.test_record_legacy_verified_transfer(
        &governance_id,
        subject_id.clone(),
        7,
        owner_key.clone(),
    )
    .await
    .unwrap();

    let keys = bob4.keys.clone();
    let local_db = local_dir.path().to_path_buf();
    let ext_db = ext_dir.path().to_path_buf();
    bob4.token.cancel();
    join_all(bob4.handler.iter_mut()).await;
    drop(bob4);

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut bob5, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!("/memory/{port}"),
        peers: vec![RoutingNode {
            peer_id: api.peer_id().to_string(),
            address: vec![node.listen_address.clone()],
        }],
        always_accept: true,
        keys: Some(keys),
        local_db: Some(local_db),
        ext_db: Some(ext_db),
        ..Default::default()
    })
    .await;
    node_running(&bob5.api).await.unwrap();
    let api5 = bob5.api.clone();
    api5.lift_subject_for_sync(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(
        api5.test_get_verified_transfer_sn(&governance_id, subject_id.clone())
            .await
            .unwrap()
            .map(|(sn, _)| sn),
        Some(7),
        "a future proof must survive reconciliation"
    );
    let (seen, _) = api5
        .test_tracker_reconcile_report(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(seen, 2, "a future proof must only replay the tail");

    bob5.token.cancel();
    node.token.cancel();
    alice.token.cancel();
    join_all(bob5.handler.iter_mut()).await;
    join_all(node.handler.iter_mut()).await;
    join_all(alice.handler.iter_mut()).await;
}

/// A proof no ledger transfer can consume fails the boot loudly:
/// three full passes find the ownership projections still stale and
/// return the functional error instead of converging or hanging, and
/// the failed lift leaves no requester or attempt behind.
#[test(tokio::test)]
async fn reconcile_unverifiable_proof_fails_after_three_passes() {
    let local_dir = tempfile::tempdir().unwrap();
    let ext_dir = tempfile::tempdir().unwrap();
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        local_db: Some(local_dir.path().to_path_buf()),
        ext_db: Some(ext_dir.path().to_path_buf()),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let api = node.api.clone();
    let owner_key = PublicKey::from_str(api.public_key()).unwrap();

    let governance_id = create_and_authorize_governance(&api, vec![]).await;
    emit_fact(
        &api,
        governance_id.clone(),
        example_schema_governance_fact(),
        true,
    )
    .await
    .unwrap();
    let (subject_id, _) =
        create_subject(&api, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &api,
        subject_id.clone(),
        json!({"ModOne": {"data": 1}}),
        true,
    )
    .await
    .unwrap();
    emit_fact(
        &api,
        subject_id.clone(),
        json!({"ModOne": {"data": 2}}),
        true,
    )
    .await
    .unwrap();

    // A consumed proof with no ledger transfer behind it: the replay
    // walks every event three times but no transfer ever consumes it.
    api.test_record_legacy_verified_transfer(
        &governance_id,
        subject_id.clone(),
        2,
        owner_key.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        api.test_get_verified_transfer_sn(&governance_id, subject_id.clone())
            .await
            .unwrap()
            .map(|(sn, _)| sn),
        Some(2),
        "the stale proof must be recorded before the reboot"
    );

    // Crash without handshake: a clean boot would skip the replay.
    let keys = node.keys.clone();
    let local_db = local_dir.path().to_path_buf();
    let ext_db = ext_dir.path().to_path_buf();
    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
    drop(node);

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        keys: Some(keys),
        local_db: Some(local_db),
        ext_db: Some(ext_db),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let api = node.api.clone();

    // Three full passes find the same stale proof and fail loud with
    // the functional error instead of converging or hanging.
    let err = api
        .lift_subject_for_sync(subject_id.clone())
        .await
        .expect_err("an unverifiable proof must fail the lift");
    let err = format!("{err:?}");
    assert!(
        err.contains("three reconciliation passes"),
        "the error must prove three passes ran, got {err}"
    );
    // The error text alone cannot prove the pass count: it is
    // hard-coded outside the loop, so a single-pass mutant would still
    // be green. The accumulated replay report does: three genesis
    // walks over three ledger events.
    let (seen, resent) = api
        .test_tracker_reconcile_report(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(
        seen, 9,
        "three passes over three ledger events must walk nine events, got {seen}"
    );
    assert_eq!(
        resent, 21,
        "three passes must resend exactly twenty-one derives, got {resent}"
    );
    // The unconsumable proof is still there: the error reports the
    // stale proof, not some other divergence.
    assert_eq!(
        api.test_get_verified_transfer_sn(&governance_id, subject_id.clone())
            .await
            .unwrap()
            .map(|(sn, _)| sn),
        Some(2),
        "the unconsumable proof must survive the failed replay"
    );
    // The failed lift holds no requester and leaves no attempt: the
    // error path registers nothing to release.
    assert!(
        !api.test_has_live_requesters(subject_id.clone())
            .await
            .unwrap(),
        "no requester may survive the failed lift"
    );
    assert!(
        api.test_list_requesters(subject_id.clone())
            .await
            .unwrap()
            .is_empty(),
        "no requester may survive the failed lift"
    );
    assert_eq!(
        api.test_active_attempts_len().await.unwrap(),
        0,
        "no copy attempt may survive the failed lift"
    );
    // The node itself stays healthy.
    node_running(&api).await.unwrap();

    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
}

/// A pending tip with correct projections still sweeps proofs on a
/// dirty boot: the tail replay removes the consumed proof without a
/// genesis walk, and a future proof survives it. Deleting only the
/// register entry never exercises this path, as the pending
/// early-return skips the proof check while the replay still sweeps.
#[test(tokio::test)]
async fn reconcile_pending_tail_replay_sweeps_consumed_proof() {
    let local_dir = tempfile::tempdir().unwrap();
    let ext_dir = tempfile::tempdir().unwrap();
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        local_db: Some(local_dir.path().to_path_buf()),
        ext_db: Some(ext_dir.path().to_path_buf()),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let api = node.api.clone();

    // Throwaway transfer target: must be a registered creator, but
    // needs no node of its own.
    let rita_key =
        KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key();
    let governance_id = create_and_authorize_governance(&api, vec![]).await;
    emit_fact(
        &api,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Rita", "key": rita_key.to_string()}]},
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
            }]},
            "roles": {
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [{"name": "Owner", "namespace": []}],
                        "validator": [{"name": "Owner", "namespace": []}],
                        "witness": [{"name": "Owner", "namespace": []}],
                        "creator": [
                            {"name": "Owner", "namespace": [], "quantity": "infinity"},
                            {"name": "Rita", "namespace": [], "quantity": "infinity"},
                        ],
                        "issuer": [{"name": "Owner", "namespace": []}],
                    },
                }],
            },
        }),
        true,
    )
    .await
    .unwrap();
    let (subject_id, _) =
        create_subject(&api, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &api,
        subject_id.clone(),
        json!({"ModOne": {"data": 1}}),
        true,
    )
    .await
    .unwrap();
    // Pending transfer at the tip, never confirmed.
    emit_transfer(&api, subject_id.clone(), rita_key.clone(), true)
        .await
        .unwrap();
    get_subject(&api, subject_id.clone(), Some(2), true)
        .await
        .unwrap();

    // The consumed proof for the pending transfer sits behind markers
    // already at the tip; projections are untouched and correct.
    api.test_record_legacy_verified_transfer(
        &governance_id,
        subject_id.clone(),
        2,
        rita_key.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        api.test_get_verified_transfer_sn(&governance_id, subject_id.clone())
            .await
            .unwrap()
            .map(|(sn, _)| sn),
        Some(2),
        "the pending proof must be recorded before the reboot"
    );

    // Crash without handshake: a clean boot would skip the replay.
    let keys = node.keys.clone();
    let local_db = local_dir.path().to_path_buf();
    let ext_db = ext_dir.path().to_path_buf();
    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
    drop(node);

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        keys: Some(keys.clone()),
        local_db: Some(local_db.clone()),
        ext_db: Some(ext_db.clone()),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let api = node.api.clone();
    api.lift_subject_for_sync(subject_id.clone()).await.unwrap();

    // The tail replay removed the consumed proof without a genesis
    // walk: a single event walked proves the early return held and no
    // full replay was needed.
    assert_eq!(
        api.test_get_verified_transfer_sn(&governance_id, subject_id.clone())
            .await
            .unwrap(),
        None,
        "the consumed pending proof must not survive the replay"
    );
    let (seen, _) = api
        .test_tracker_reconcile_report(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(
        seen, 1,
        "a pending tip with correct projections replays only its tip"
    );

    // A future proof is not consumed by the tip it never reached: it
    // survives the same tail replay untouched.
    api.test_record_legacy_verified_transfer(
        &governance_id,
        subject_id.clone(),
        7,
        rita_key,
    )
    .await
    .unwrap();
    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
    drop(node);

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        keys: Some(keys),
        local_db: Some(local_db),
        ext_db: Some(ext_db),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let api = node.api.clone();
    api.lift_subject_for_sync(subject_id.clone()).await.unwrap();
    assert_eq!(
        api.test_get_verified_transfer_sn(&governance_id, subject_id.clone())
            .await
            .unwrap()
            .map(|(sn, _)| sn),
        Some(7),
        "a future proof must survive the replay"
    );
    let (seen, _) = api
        .test_tracker_reconcile_report(subject_id.clone())
        .await
        .unwrap();
    assert_eq!(seen, 1, "a future proof must not force a genesis walk");

    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
}

/// Dirty boot restores the external subject row: stuck-active rows
/// go inactive and missing rows come back inactive, exactly one row
/// each. The live EOL sends can be cut by a crash after ledger and
/// node went inactive, and no later replay touches the external
/// table again.
#[test(tokio::test)]
async fn reconcile_eol_marks_external_subject_inactive() {
    let local_dir = tempfile::tempdir().unwrap();
    let ext_dir = tempfile::tempdir().unwrap();
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        local_db: Some(local_dir.path().to_path_buf()),
        ext_db: Some(ext_dir.path().to_path_buf()),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let api = node.api.clone();

    let governance_id = create_and_authorize_governance(&api, vec![]).await;
    emit_fact(
        &api,
        governance_id.clone(),
        example_schema_governance_fact(),
        true,
    )
    .await
    .unwrap();
    let (subject_stuck, _) =
        create_subject(&api, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &api,
        subject_stuck.clone(),
        json!({"ModOne": {"data": 1}}),
        true,
    )
    .await
    .unwrap();
    let (subject_gone, _) =
        create_subject(&api, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &api,
        subject_gone.clone(),
        json!({"ModOne": {"data": 2}}),
        true,
    )
    .await
    .unwrap();
    emit_eol(&api, subject_stuck.clone(), true).await.unwrap();
    emit_eol(&api, subject_gone.clone(), true).await.unwrap();

    fn external_rows(
        ext_db: &std::path::Path,
        subject_id: &DigestIdentifier,
    ) -> Vec<i64> {
        let conn =
            rusqlite::Connection::open(ext_db.join("database.db")).unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT active FROM register_subjects WHERE subject_id = ?1",
            )
            .unwrap();
        stmt.query_map(rusqlite::params![subject_id.to_string()], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
        .map(|value| value.unwrap())
        .collect()
    }

    assert_eq!(
        external_rows(ext_dir.path(), &subject_stuck),
        vec![0],
        "live EOL must mark the row inactive"
    );
    assert_eq!(
        external_rows(ext_dir.path(), &subject_gone),
        vec![0],
        "live EOL must mark the row inactive"
    );

    // Exact crash cut, repeated: one row stuck active, the other
    // one missing, while ledger and node are already inactive. Every
    // dirty boot must converge to exactly one inactive row per
    // subject, with no resurrection, no duplicates and no
    // reactivation on later passes.
    let mut keys = node.keys.clone();
    let mut local_db = local_dir.path().to_path_buf();
    let mut ext_db = ext_dir.path().to_path_buf();
    for pass in 1..=3 {
        {
            let conn =
                rusqlite::Connection::open(ext_dir.path().join("database.db"))
                    .unwrap();
            conn.busy_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            conn.execute(
                "UPDATE register_subjects SET active = 1 WHERE subject_id = ?1",
                rusqlite::params![subject_stuck.to_string()],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM register_subjects WHERE subject_id = ?1",
                rusqlite::params![subject_gone.to_string()],
            )
            .unwrap();
        }
        assert_eq!(
            external_rows(ext_dir.path(), &subject_stuck),
            vec![1],
            "pass {pass}: surgery must leave the row stuck active"
        );
        assert!(
            external_rows(ext_dir.path(), &subject_gone).is_empty(),
            "pass {pass}: surgery must leave no row"
        );

        node.token.cancel();
        join_all(node.handler.iter_mut()).await;
        drop(node);

        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let (rebooted, _) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!("/memory/{port}"),
            always_accept: true,
            keys: Some(keys),
            local_db: Some(local_db),
            ext_db: Some(ext_db),
            ..Default::default()
        })
        .await;
        node_running(&rebooted.api).await.unwrap();
        let api = rebooted.api.clone();
        api.lift_subject_for_sync(subject_stuck.clone())
            .await
            .unwrap();
        api.lift_subject_for_sync(subject_gone.clone())
            .await
            .unwrap();

        // One single inactive row each: no resurrection of deleted
        // subjects, no duplicated rows, no stuck-active row.
        assert_eq!(
            external_rows(ext_dir.path(), &subject_stuck),
            vec![0],
            "pass {pass}: stuck-active row must go inactive"
        );
        assert_eq!(
            external_rows(ext_dir.path(), &subject_gone),
            vec![0],
            "pass {pass}: missing row must come back inactive"
        );

        keys = rebooted.keys.clone();
        local_db = local_dir.path().to_path_buf();
        ext_db = ext_dir.path().to_path_buf();
        node = rebooted;
    }

    // Idempotent no-op: one more crash and dirty boot without any fresh
    // surgery must leave the already-repaired rows untouched. This
    // proves a second reconciliation over repaired state is a no-op,
    // not just repeated repair of new corruption.
    assert_eq!(
        external_rows(ext_dir.path(), &subject_stuck),
        vec![0],
        "before the no-op boot both rows must already be inactive"
    );
    assert_eq!(
        external_rows(ext_dir.path(), &subject_gone),
        vec![0],
        "before the no-op boot both rows must already be inactive"
    );
    {
        node.token.cancel();
        join_all(node.handler.iter_mut()).await;
        drop(node);

        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let (rebooted, _) = create_node(CreateNodeConfig {
            node_type: NodeType::Bootstrap,
            listen_address: format!("/memory/{port}"),
            always_accept: true,
            keys: Some(keys),
            local_db: Some(local_db),
            ext_db: Some(ext_db),
            ..Default::default()
        })
        .await;
        node_running(&rebooted.api).await.unwrap();
        let api = rebooted.api.clone();
        api.lift_subject_for_sync(subject_stuck.clone())
            .await
            .unwrap();
        api.lift_subject_for_sync(subject_gone.clone())
            .await
            .unwrap();

        assert_eq!(
            external_rows(ext_dir.path(), &subject_stuck),
            vec![0],
            "the no-op boot must keep exactly one inactive row"
        );
        assert_eq!(
            external_rows(ext_dir.path(), &subject_gone),
            vec![0],
            "the no-op boot must keep exactly one inactive row"
        );
        node = rebooted;
    }

    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
}

/// A cut between genesis apply and Node registration must heal on
/// dirty boot: the replay re-emits the missing Node registration,
/// so lift converges with the entry, the distributor and the
/// subject present. Non-owner variant: without the re-emit the lift
/// would succeed while `GetSubjectData` stays `None`.
#[test(tokio::test)]
async fn reconcile_heals_missing_node_registration() {
    let local_dir = tempfile::tempdir().unwrap();
    let ext_dir = tempfile::tempdir().unwrap();
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _node_dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let owner = node.api.clone();
    let owner_key = PublicKey::from_str(owner.public_key()).unwrap();

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut r, r_dirs) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!("/memory/{port}"),
        peers: vec![RoutingNode {
            peer_id: owner.peer_id().to_string(),
            address: vec![node.listen_address.clone()],
        }],
        always_accept: true,
        local_db: Some(local_dir.path().to_path_buf()),
        ext_db: Some(ext_dir.path().to_path_buf()),
        ..Default::default()
    })
    .await;
    node_running(&r.api).await.unwrap();
    let rita = r.api.clone();
    let rita_key = PublicKey::from_str(rita.public_key()).unwrap();

    let governance_id =
        create_and_authorize_governance(&owner, vec![&rita]).await;
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Rita", "key": rita.public_key()}]},
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
            }]},
            "roles": {
                "governance": {"add": {"witness": ["Rita"]}},
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [{"name": "Owner", "namespace": []}],
                        "validator": [{"name": "Owner", "namespace": []}],
                        "witness": [{"name": "Owner", "namespace": []}, {"name": "Rita", "namespace": []}],
                        "creator": [
                            {"name": "Owner", "namespace": [], "quantity": "infinity"},
                            {"name": "Rita", "namespace": [], "quantity": "infinity"},
                        ],
                        "issuer": [{"name": "Owner", "namespace": []}, {"name": "Rita", "namespace": []}],
                    },
                }],
            },
        }),
        true,
    )
    .await
    .unwrap();
    rita.authorize_governance(
        governance_id.clone(),
        AuthWitness::One(owner_key.clone()),
    )
    .await
    .unwrap();
    rita.update_subject(governance_id.clone()).await.unwrap();
    get_subject(&rita, governance_id.clone(), None, true)
        .await
        .unwrap();

    // Isolate rita: every tracker byte below arrives through the
    // test's own calls, never through background sync.
    for message in [
        FaultMessage::DistributionLedgerRes,
        FaultMessage::DistributionLastEventReq,
        FaultMessage::DistributionLedgerReq,
    ] {
        owner
            .test_install_fault(FaultRule {
                direction: FaultDirection::Outbound,
                message,
                peer: Some(
                    PublicKey::from_str(rita.public_key()).expect("node key"),
                ),
                remaining: None,
                action: FaultAction::Drop,
            })
            .await
            .unwrap();
    }

    let (subject_id, _) =
        create_subject(&owner, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &owner,
        subject_id.clone(),
        json!({"ModOne": {"data": 1}}),
        true,
    )
    .await
    .unwrap();
    let genesis = owner
        .test_get_tracker_ledger(subject_id.clone(), 0)
        .await
        .unwrap()
        .into_iter()
        .find(|event| event.sn == 0)
        .expect("tracker genesis must exist");

    // The cut: genesis lands in the journal but the Node entry never
    // does, and the creation reports its error instead of confirming.
    rita.test_arm_fail_next_node_register().await.unwrap();
    assert!(
        rita.test_up_subject_with_create(subject_id.clone(), genesis.clone(),)
            .await
            .is_err(),
        "a failed registration must not confirm the creation"
    );
    assert!(
        !rita
            .test_node_has_subject(subject_id.clone())
            .await
            .unwrap(),
        "no partial tracker may be registered in Node"
    );

    // Dirty reboot: no clean-shutdown handshake, so the replay runs.
    let keys = r.keys.clone();
    let local_db = local_dir.path().to_path_buf();
    let ext_db = ext_dir.path().to_path_buf();
    r.token.cancel();
    join_all(r.handler.iter_mut()).await;
    drop(r);
    drop(r_dirs);

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut r2, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!("/memory/{port}"),
        peers: vec![RoutingNode {
            peer_id: owner.peer_id().to_string(),
            address: vec![node.listen_address.clone()],
        }],
        always_accept: true,
        keys: Some(keys.clone()),
        local_db: Some(local_db.clone()),
        ext_db: Some(ext_db.clone()),
        ..Default::default()
    })
    .await;
    node_running(&r2.api).await.unwrap();
    let healed = r2.api.clone();
    healed
        .lift_subject_for_sync(subject_id.clone())
        .await
        .unwrap();
    assert!(
        healed
            .test_node_has_subject(subject_id.clone())
            .await
            .unwrap(),
        "the replay must restore the Node entry"
    );
    assert_eq!(
        healed
            .test_get_node_subject_data(subject_id.clone())
            .await
            .unwrap(),
        Some(ave_core::node::SubjectData::Tracker {
            governance_id: governance_id.clone(),
            schema_id: ave_common::SchemaType::Type("Example".to_owned()),
            namespace: String::new(),
            active: true,
        }),
        "the restored entry must be the real Tracker metadata"
    );
    assert!(
        healed
            .test_has_distributor(subject_id.clone())
            .await
            .unwrap(),
        "the replay must restore the distributor"
    );
    get_subject(&healed, subject_id.clone(), Some(0), true)
        .await
        .unwrap();

    // Post-heal transfers converge to the final owner without
    // duplicating the replayed derives: the healed subject syncs,
    // confirms and stays converged across a clean reboot.
    // Clear both sides: the setup Drops isolated the cut, now the
    // live copy must flow again.
    healed.test_clear_faults().await.unwrap();
    owner.test_clear_faults().await.unwrap();
    emit_transfer(&owner, subject_id.clone(), rita_key.clone(), true)
        .await
        .unwrap();
    healed
        .authorize_governance(
            subject_id.clone(),
            ave_core::auth::AuthWitness::One(owner_key.clone()),
        )
        .await
        .unwrap();
    healed.update_subject(subject_id.clone()).await.unwrap();
    get_subject(&healed, subject_id.clone(), Some(2), true)
        .await
        .unwrap();
    emit_confirm(&healed, subject_id.clone(), None, true)
        .await
        .unwrap();
    owner.update_subject(subject_id.clone()).await.unwrap();
    for api in [&owner, &healed] {
        let state = get_subject(api, subject_id.clone(), Some(3), true)
            .await
            .unwrap();
        assert_eq!(state.sn, 3, "transfer and confirm must converge");
        assert_eq!(
            state.owner,
            rita.public_key(),
            "the final owner must be the healed node"
        );
    }

    // Clean shutdown and repeat: the converged state survives a
    // clean boot with no replay duplication.
    healed.prepare_clean_shutdown().await;
    r2.token.cancel();
    join_all(r2.handler.iter_mut()).await;
    drop(r2);
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut r3, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Addressable,
        listen_address: format!("/memory/{port}"),
        peers: vec![RoutingNode {
            peer_id: owner.peer_id().to_string(),
            address: vec![node.listen_address.clone()],
        }],
        always_accept: true,
        keys: Some(keys),
        local_db: Some(local_db),
        ext_db: Some(ext_dir.path().to_path_buf()),
        ..Default::default()
    })
    .await;
    node_running(&r3.api).await.unwrap();
    let again = r3.api.clone();
    again
        .lift_subject_for_sync(subject_id.clone())
        .await
        .unwrap();
    assert!(
        again
            .test_node_has_subject(subject_id.clone())
            .await
            .unwrap(),
        "the clean boot must keep the Node entry"
    );
    assert_eq!(
        again
            .test_get_node_subject_data(subject_id.clone())
            .await
            .unwrap(),
        Some(ave_core::node::SubjectData::Tracker {
            governance_id: governance_id.clone(),
            schema_id: ave_common::SchemaType::Type("Example".to_owned()),
            namespace: String::new(),
            active: true,
        }),
        "the clean boot must keep the Tracker metadata"
    );
    assert!(
        again
            .test_has_distributor(subject_id.clone())
            .await
            .unwrap(),
        "the clean boot must keep the distributor"
    );
    let state = get_subject(&again, subject_id.clone(), Some(3), true)
        .await
        .unwrap();
    assert_eq!(state.sn, 3, "the clean boot must keep the tip");
    assert_eq!(
        state.owner,
        rita.public_key(),
        "the clean boot must keep the final owner"
    );

    node.token.cancel();
    r3.token.cancel();
    join_all(node.handler.iter_mut().chain(r3.handler.iter_mut())).await;
}

/// Same cut on the owning node itself: its own create reports the
/// registration error instead of confirming, and a dirty boot heals
/// it the same way. Without the replayed Node registration the
/// ownership check would fail three passes and the lift with it.
#[test(tokio::test)]
async fn reconcile_heals_missing_node_registration_owner() {
    let local_dir = tempfile::tempdir().unwrap();
    let ext_dir = tempfile::tempdir().unwrap();
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        local_db: Some(local_dir.path().to_path_buf()),
        ext_db: Some(ext_dir.path().to_path_buf()),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let owner = node.api.clone();

    let governance_id = create_and_authorize_governance(&owner, vec![]).await;
    emit_fact(
        &owner,
        governance_id.clone(),
        json!({
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
            }]},
            "roles": {
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [{"name": "Owner", "namespace": []}],
                        "validator": [{"name": "Owner", "namespace": []}],
                        "witness": [{"name": "Owner", "namespace": []}],
                        "creator": [{"name": "Owner", "namespace": [], "quantity": "infinity"}],
                        "issuer": [{"name": "Owner", "namespace": []}],
                    },
                }],
            },
        }),
        true,
    )
    .await
    .unwrap();
    get_subject(&owner, governance_id.clone(), None, true)
        .await
        .unwrap();

    // The owner's own create hits the same genesis-before-register
    // cut when registration fails. The id is known on acceptance,
    // before the request settles, so the reboot can lift it after.
    owner.test_arm_fail_next_node_register().await.unwrap();
    let (subject_id, request_id) =
        create_subject(&owner, governance_id.clone(), "Example", "", false)
            .await
            .unwrap();
    let start = tokio::time::Instant::now();
    for _ in 0..200 {
        if let Ok(state) = owner.get_request_state(request_id.clone()).await {
            match state.state {
                RequestState::Finish
                | RequestState::Abort { .. }
                | RequestState::Invalid { .. } => break,
                _ => {}
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "the failed creation must settle instead of hanging"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(
        !owner
            .test_node_has_subject(subject_id.clone())
            .await
            .unwrap(),
        "no partial tracker may be registered in Node"
    );

    // Dirty reboot: no clean-shutdown handshake, so the replay runs.
    let keys = node.keys.clone();
    let local_db = local_dir.path().to_path_buf();
    let ext_db = ext_dir.path().to_path_buf();
    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
    drop(node);

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node2, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        keys: Some(keys),
        local_db: Some(local_db),
        ext_db: Some(ext_db),
        ..Default::default()
    })
    .await;
    node_running(&node2.api).await.unwrap();
    let healed = node2.api.clone();
    healed
        .lift_subject_for_sync(subject_id.clone())
        .await
        .unwrap();
    assert!(
        healed
            .test_node_has_subject(subject_id.clone())
            .await
            .unwrap(),
        "the replay must restore the Node entry"
    );
    assert_eq!(
        healed
            .test_get_node_subject_data(subject_id.clone())
            .await
            .unwrap(),
        Some(ave_core::node::SubjectData::Tracker {
            governance_id: governance_id.clone(),
            schema_id: ave_common::SchemaType::Type("Example".to_owned()),
            namespace: String::new(),
            active: true,
        }),
        "the restored entry must be the real Tracker metadata"
    );
    assert!(
        healed
            .test_has_distributor(subject_id.clone())
            .await
            .unwrap(),
        "the replay must restore the distributor"
    );
    get_subject(&healed, subject_id.clone(), Some(0), true)
        .await
        .unwrap();

    node2.token.cancel();
    join_all(node2.handler.iter_mut()).await;
}

/// A clean shutdown followed by new activity and a crash must
/// still boot dirty. The pre-start marker voids the previous clean
/// state, so the replay heals a stuck-active EOL row, a missing row,
/// a moved ownership projection and a lagging sink instead of
/// skipping everything as clean.
#[test(tokio::test)]
async fn dirty_boot_flag_survives_clean_shutdown_then_crash() {
    fn external_rows(
        ext_dir: &std::path::Path,
        subject_id: &DigestIdentifier,
    ) -> Vec<i64> {
        let conn =
            rusqlite::Connection::open(ext_dir.join("database.db")).unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT active FROM register_subjects WHERE subject_id = ?1",
            )
            .unwrap();
        stmt.query_map(rusqlite::params![subject_id.to_string()], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
        .map(|value| value.unwrap())
        .collect()
    }

    let local_dir = tempfile::tempdir().unwrap();
    let ext_dir = tempfile::tempdir().unwrap();
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        local_db: Some(local_dir.path().to_path_buf()),
        ext_db: Some(ext_dir.path().to_path_buf()),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let api = node.api.clone();
    let owner_key = PublicKey::from_str(api.public_key()).unwrap();
    // Throwaway projection target: must be a registered creator, but
    // needs no node of its own.
    let rita_key =
        KeyPair::Ed25519(Ed25519Signer::generate().unwrap()).public_key();

    let governance_id = create_and_authorize_governance(&api, vec![]).await;
    emit_fact(
        &api,
        governance_id.clone(),
        json!({
            "members": {"add": [{"name": "Rita", "key": rita_key.to_string()}]},
            "schemas": {"add": [{
                "id": "Example",
                "contract": EXAMPLE_CONTRACT,
                "initial_value": {"one": 0, "two": 0, "three": 0},
            }]},
            "roles": {
                "schema": [{
                    "schema_id": "Example",
                    "add": {
                        "evaluator": [{"name": "Owner", "namespace": []}],
                        "validator": [{"name": "Owner", "namespace": []}],
                        "witness": [{"name": "Owner", "namespace": []}],
                        "creator": [
                            {"name": "Owner", "namespace": [], "quantity": "infinity"},
                            {"name": "Rita", "namespace": [], "quantity": "infinity"},
                        ],
                        "issuer": [{"name": "Owner", "namespace": []}],
                    },
                }],
            },
        }),
        true,
    )
    .await
    .unwrap();
    let (subject_stuck, _) =
        create_subject(&api, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &api,
        subject_stuck.clone(),
        json!({"ModOne": {"data": 1}}),
        true,
    )
    .await
    .unwrap();
    let (subject_gone, _) =
        create_subject(&api, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &api,
        subject_gone.clone(),
        json!({"ModOne": {"data": 2}}),
        true,
    )
    .await
    .unwrap();
    emit_eol(&api, subject_stuck.clone(), true).await.unwrap();
    emit_eol(&api, subject_gone.clone(), true).await.unwrap();
    assert_eq!(
        external_rows(ext_dir.path(), &subject_stuck),
        vec![0],
        "live EOL must mark the row inactive"
    );
    assert_eq!(
        external_rows(ext_dir.path(), &subject_gone),
        vec![0],
        "live EOL must mark the row inactive"
    );

    // Graceful shutdown, then a clean boot that must stay clean: the
    // node works and the new activity below is ordinary live traffic.
    api.prepare_clean_shutdown().await;
    let keys = node.keys.clone();
    let local_db = local_dir.path().to_path_buf();
    let ext_db = ext_dir.path().to_path_buf();
    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
    drop(node);

    let sink = TestSink::start().await;
    sink.set_mode(ResponseMode::ClientError).await;
    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        keys: Some(keys.clone()),
        local_db: Some(local_db.clone()),
        ext_db: Some(ext_db.clone()),
        sinks: example_sink_config(sink.url(), Some(governance_id.to_string())),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let api = node.api.clone();
    let (subject_new, _) =
        create_subject(&api, governance_id.clone(), "Example", "", true)
            .await
            .unwrap();
    emit_fact(
        &api,
        subject_new.clone(),
        json!({"ModOne": {"data": 3}}),
        true,
    )
    .await
    .unwrap();
    wait_for_sink_blocked(&api, "example-sink").await;

    // Diverge the derived state while live: move the ownership
    // projections of the still-active subject away. Only a dirty
    // boot replays genesis back over the live move. EOL subjects
    // deliberately skip ownership convergence (their external row
    // is healed by the register backstop instead), so the moved
    // subject must stay active here.
    api.test_move_ownership_projection(
        governance_id.clone(),
        subject_new.clone(),
        rita_key,
        ave_common::SchemaType::Type("Example".to_owned()),
        String::new(),
        1,
    )
    .await
    .unwrap();

    // Crash with no handshake: the previous clean shutdown must not
    // launder this dirty stop into a clean boot.
    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
    drop(node);
    {
        let conn =
            rusqlite::Connection::open(ext_dir.path().join("database.db"))
                .unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        conn.execute(
            "UPDATE register_subjects SET active = 1 WHERE subject_id = ?1",
            rusqlite::params![subject_stuck.to_string()],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM register_subjects WHERE subject_id = ?1",
            rusqlite::params![subject_gone.to_string()],
        )
        .unwrap();
    }
    assert_eq!(
        external_rows(ext_dir.path(), &subject_stuck),
        vec![1],
        "surgery must leave the row stuck active"
    );
    assert!(
        external_rows(ext_dir.path(), &subject_gone).is_empty(),
        "surgery must leave no row"
    );

    let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
    let (mut node, _) = create_node(CreateNodeConfig {
        node_type: NodeType::Bootstrap,
        listen_address: format!("/memory/{port}"),
        always_accept: true,
        keys: Some(keys),
        local_db: Some(local_db),
        ext_db: Some(ext_db),
        sinks: example_sink_config(sink.url(), Some(governance_id.to_string())),
        ..Default::default()
    })
    .await;
    node_running(&node.api).await.unwrap();
    let api = node.api.clone();
    api.lift_subject_for_sync(subject_stuck.clone())
        .await
        .unwrap();
    api.lift_subject_for_sync(subject_gone.clone())
        .await
        .unwrap();
    api.lift_subject_for_sync(subject_new.clone())
        .await
        .unwrap();

    // All three backstops ran: EOL rows converge, the moved
    // ownership projection of the active subject is restored, and
    // the frozen sink is marked lagging for its missed tail.
    assert_eq!(
        external_rows(ext_dir.path(), &subject_stuck),
        vec![0],
        "stuck-active row must go inactive"
    );
    assert_eq!(
        external_rows(ext_dir.path(), &subject_gone),
        vec![0],
        "missing row must come back inactive"
    );
    assert_eq!(
        api.test_ownership_projection(
            governance_id.clone(),
            subject_new.clone(),
            owner_key,
            ave_common::SchemaType::Type("Example".to_owned()),
            String::new(),
        )
        .await
        .unwrap(),
        (true, None, true),
        "the moved ownership projection must converge back"
    );
    assert_sink_lagging(&api, "example-sink", 1).await;

    // Unblock: the missed tail is delivered. Delivery is
    // at-least-once, so a re-driven catch-up may repeat the tail;
    // wait until both SNs have arrived at least once and assert the
    // deduplicated order instead of the raw stream.
    sink.set_mode(ResponseMode::Accept).await;
    api.unblock_sink("example-sink".to_owned()).await.unwrap();
    let subject_new_str = subject_new.to_string();
    let mut sns: Vec<u64> = Vec::new();
    for _ in 0..300 {
        sns = deduplicate_events_by_sn(&sink.snapshot().await)
            .into_iter()
            .filter(|e| e.subject_id() == subject_new_str.as_str())
            .map(|e| e.sn())
            .collect();
        if sns == vec![0u64, 1u64] {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        sns,
        vec![0u64, 1u64],
        "the missed tail must arrive in order"
    );
    assert_eq!(
        external_rows(ext_dir.path(), &subject_stuck),
        vec![0],
        "catch-up must not resurrect the EOL row"
    );

    node.token.cancel();
    join_all(node.handler.iter_mut()).await;
}
