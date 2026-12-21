use ave_http::config_types::{
    ConfigHttp, HashAlgorithmHttp, KeyPairAlgorithmHttp, LoggingRotationHttp,
    MemoryLimitsConfigHttp, NodeTypeHttp,
};
use ave_http::doc::ApiDoc;
use std::{
    collections::{BTreeSet, HashSet},
    time::Duration,
};
use test_log::test;
use utoipa::OpenApi;

use ave_bridge::ave_common::{
    DataToSinkEvent, SchemaType,
    bridge::request::{ActorTreeQuery, ApprovalState, SinkDeliveriesQuery},
    identity::{KeyPair, keys::Ed25519Signer},
    response::{
        ActorTreeNodeView, ActorTreeResponse, ApprovalEntry, CompResDB,
        EvalResDB, GovsData, LedgerDB, PaginatorAborts, PaginatorEvents,
        RequestData, RequestEventDB, RequestInfo, RequestInfoExtend,
        RequestState, SinkDeliveryState, SinkEventsPage, SubjectDB, SubjsData,
        TransferSubject, WatchdogIncidentRow,
    },
};
use reqwest::Client;
use serde_json::{Value, json};

use crate::common::{
    EXAMPLE_CONTRACT, MEMBER_PUBLIC_KEY, TestServer,
    add_example_schema_to_governance, add_governance_member_as_witness,
    create_governance, create_subject, make_request,
    materialize_role_test_path, role_test_request_body,
    server_auth_route_catalog, server_main_route_catalog,
    server_public_auth_route_catalog, wait_request_finish,
};

pub mod common;

// =============================================================================
// Business Logic Endpoints Deserialization Tests
// =============================================================================
// These tests verify that HTTP request/response serialization works correctly
// for all business logic endpoints. They don't test the business logic itself
// (that's tested in core), but rather the HTTP layer deserialization.

async fn fact_req_schema(
    client: &Client,
    server: &TestServer,
    subject_id: &str,
    public_key: &str,
) -> Value {
    let request = json!({
        "request": {
            "event": "fact",
            "data": {
                "subject_id": subject_id.to_string(),
                "payload": {
                "members": {
                    "add": [
                        {
                            "name": "node1",
                            "key": public_key
                        }
                    ]
                },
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
                        }
                    ]
                },
                "roles": {
                    "schema":
                        [
                        {
                            "schema_id": "Example1",
                                "add": {
                                    "evaluator": [
                                        {
                                            "name": "Owner",
                                            "namespace": []
                                        },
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
                                        },
                                        {
                                            "name": "node1",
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
                        },
                            {
                            "schema_id": "Example2",
                                "add": {
                                    "evaluator": [
                                        {
                                            "name": "Owner",
                                            "namespace": []
                                        },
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
                                        },
                                        {
                                            "name": "node1",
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
                },
                "policies": {
                    "schema": [
                        {
                            "schema_id": "Example1",

                                "change": {
                                   "evaluate": {
                                        "fixed": 1
                                   },
                                   "validate": {
                                        "fixed": 1
                                   }
                                }

                        },
                        {
                            "schema_id": "Example2",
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
            }
            }
        }
    });

    let (status, body) = make_request(
        client,
        &server.url("/requests"),
        "POST",
        None,
        Some(serde_json::to_value(request).unwrap()),
    )
    .await;
    assert!(status.is_success());

    body
}

async fn transfer_req(
    client: &Client,
    server: &TestServer,
    subject_id: &str,
    public_key: &str,
) -> Value {
    let request = json!({
        "request": {
            "event": "transfer",
            "data": {
                "subject_id": subject_id.to_string(),
                "new_owner": public_key.to_string()
            }
        }
    });

    let (status, body) = make_request(
        client,
        &server.url("/requests"),
        "POST",
        None,
        Some(serde_json::to_value(request).unwrap()),
    )
    .await;
    assert!(status.is_success());

    body
}

async fn reject_req(
    client: &Client,
    server: &TestServer,
    subject_id: &str,
) -> Value {
    let request = json!({
        "request": {
            "event": "reject",
            "data": {
                "subject_id": subject_id.to_string()
            }
        }
    });

    let (status, body) = make_request(
        client,
        &server.url("/requests"),
        "POST",
        None,
        Some(serde_json::to_value(request).unwrap()),
    )
    .await;
    assert!(status.is_success());

    body
}

async fn confirm_req(
    client: &Client,
    server: &TestServer,
    subject_id: &str,
) -> Value {
    let request = json!({
        "request": {
            "event": "confirm",
            "data": {
                "subject_id": subject_id.to_string(),
                "name_old_owner": "Old_Owner"
            }
        }
    });

    let (status, body) = make_request(
        client,
        &server.url("/requests"),
        "POST",
        None,
        Some(serde_json::to_value(request).unwrap()),
    )
    .await;
    assert!(status.is_success());

    body
}

async fn eol_req(
    client: &Client,
    server: &TestServer,
    subject_id: &str,
) -> Value {
    let request = json!({
        "request": {
            "event": "eol",
            "data": {
                "subject_id": subject_id.to_string(),
            }
        }
    });

    let (status, body) = make_request(
        client,
        &server.url("/requests"),
        "POST",
        None,
        Some(serde_json::to_value(request).unwrap()),
    )
    .await;
    assert!(status.is_success());

    body
}

#[test(tokio::test)]
async fn test_request_deserialization() {
    // GET /requests/{request-id} -> RequestInfo
    // GET /requests -> Vec<RequestInfo>
    // POST /requests -> RequestData
    let Some((server, _dirs)) = TestServer::build(false, false, None).await
    else {
        return;
    };
    let client = Client::new();

    let body = create_governance(&client, &server, None).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let res: Value;
    let __http_poll_started_1 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_1.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            res = body;
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let request_info: RequestInfo = serde_json::from_value(res).unwrap();
    assert_eq!(request_info.state, RequestState::Finish);
    assert_eq!(request_info.version, 0);

    let (.., body) =
        make_request(&client, &server.url("/requests"), "GET", None, None)
            .await;

    let request_info: Vec<RequestInfoExtend> =
        serde_json::from_value(body).unwrap();
    assert_eq!(request_info.len(), 1);
    assert_eq!(request_info[0].state, RequestState::Finish);
    assert_eq!(request_info[0].version, 0);

    // `limit`/`offset` page, typed.
    let (status, body) = make_request(
        &client,
        &server.url("/requests?limit=10&offset=0"),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "{body}");
    let request_info: Vec<RequestInfoExtend> =
        serde_json::from_value(body).unwrap();
    assert_eq!(request_info.len(), 1);
    assert_eq!(request_info[0].request_id, request_data.request_id);
}

// --- Approval Endpoints ---
#[test(tokio::test)]
async fn test_approval_deserialization() {
    // GET /approvals/{subject_id}?state={ApprovalState} -> Option<ApprovalEntry>
    // GET /approvals?state={ApprovalState} -> Vec<ApprovalEntry>
    // PATCH /approvals/{subject_id} + Json<PatchApproval> -> String

    let Some((server, _dirs)) = TestServer::build(false, false, None).await
    else {
        return;
    };
    let client = Client::new();

    let body = create_governance(&client, &server, None).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    // The create request must be fully applied before emitting governance
    // facts: under load the subject is not the node's owner yet and the fact
    // is rejected with "not the owner of subject".
    wait_request_finish(&client, &server, None, &request_data.request_id).await;

    let public_key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let body = add_governance_member_as_witness(
        &client,
        &server,
        None,
        &request_data.subject_id,
        &public_key,
    )
    .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let started = std::time::Instant::now();
    let approval = loop {
        let (status, body) = make_request(
            &client,
            &server.url(&format!("/approvals/{}", request_data.subject_id)),
            "GET",
            None,
            None,
        )
        .await;
        assert!(status.is_success(), "get approval failed: {body}");
        let approval: Option<ApprovalEntry> =
            serde_json::from_value(body).unwrap();
        if let Some(approval) = approval {
            break approval;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "pending approval for {} was never registered",
            request_data.subject_id
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    assert_eq!(approval.state, ApprovalState::Pending);
    assert_eq!(approval.request.sn, 1);
    assert_eq!(approval.request.gov_version, 0);
    assert_eq!(approval.request.subject_id, request_data.subject_id);
    assert!(!approval.request_id.is_empty());

    let (.., body) = make_request(
        &client,
        &server.url(&format!(
            "/approvals/{}?state=accepted",
            request_data.subject_id
        )),
        "GET",
        None,
        None,
    )
    .await;
    let approval_empty: Option<ApprovalEntry> =
        serde_json::from_value(body).unwrap();
    assert!(approval_empty.is_none());

    let (.., body) = make_request(
        &client,
        &server.url(&"/approvals".to_string()),
        "GET",
        None,
        None,
    )
    .await;

    let approvals: Vec<ApprovalEntry> = serde_json::from_value(body).unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].state, ApprovalState::Pending);
    assert_eq!(approvals[0].request.sn, 1);
    assert_eq!(approvals[0].request.gov_version, 0);
    assert_eq!(approvals[0].request.subject_id, request_data.subject_id);

    let (.., body) = make_request(
        &client,
        &server.url(&"/approvals?state=accepted".to_string()),
        "GET",
        None,
        None,
    )
    .await;

    let approvals_empty: Vec<ApprovalEntry> =
        serde_json::from_value(body).unwrap();
    assert!(approvals_empty.is_empty());

    let (status, body) = make_request(
        &client,
        &server.url(&format!("/approvals/{}", request_data.subject_id)),
        "PATCH",
        None,
        Some(json!({
            "state": "accepted",
            "expected_request_id": approval.request_id,
            "expected_version": approval.version,
            "expected_issued_at": approval.request.issued_at,
        })),
    )
    .await;

    assert!(status.is_success());

    let res: String = serde_json::from_value(body).unwrap();
    assert_eq!(
        res,
        format!(
            "The approval request {} (version {}) for subject {} has changed to accepted",
            approval.request_id, approval.version, request_data.subject_id
        )
    );

    let (.., body) = make_request(
        &client,
        &server.url(&format!(
            "/approvals/{}?state=accepted",
            request_data.subject_id
        )),
        "GET",
        None,
        None,
    )
    .await;

    let approval: Option<ApprovalEntry> = serde_json::from_value(body).unwrap();
    let approval = approval.unwrap();
    assert_eq!(approval.state, ApprovalState::Accepted);
    assert_eq!(approval.request.sn, 1);
    assert_eq!(approval.request.gov_version, 0);
    assert_eq!(approval.request.subject_id, request_data.subject_id);

    let (.., body) = make_request(
        &client,
        &server.url(&"/approvals?state=accepted".to_string()),
        "GET",
        None,
        None,
    )
    .await;

    let approvals: Vec<ApprovalEntry> = serde_json::from_value(body).unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].state, ApprovalState::Accepted);
    assert_eq!(approvals[0].request.sn, 1);
    assert_eq!(approvals[0].request.gov_version, 0);
    assert_eq!(approvals[0].request.subject_id, request_data.subject_id);

    // `limit`/`offset` page with `state`, typed.
    let (status, body) = make_request(
        &client,
        &server.url(&"/approvals?state=accepted&limit=10&offset=0".to_string()),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "{body}");
    let approvals: Vec<ApprovalEntry> = serde_json::from_value(body).unwrap();
    assert_eq!(approvals.len(), 1);
}

// --- Manual approval binds the vote to the consulted request ---
#[test(tokio::test)]
async fn test_approval_rejects_stale_identity() {
    // A vote for a superseded request must fail with 409 instead of
    // signing a change the operator never reviewed; repeating the
    // same decision on the same request stays accepted.
    let Some((server, _dirs)) = TestServer::build(false, false, None).await
    else {
        return;
    };
    let client = Client::new();

    let body = create_governance(&client, &server, None).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    wait_request_finish(&client, &server, None, &request_data.request_id).await;

    async fn poll_pending(
        client: &Client,
        server: &TestServer,
        subject_id: &str,
    ) -> ApprovalEntry {
        let started = std::time::Instant::now();
        loop {
            let (status, body) = make_request(
                client,
                &server.url(&format!("/approvals/{subject_id}")),
                "GET",
                None,
                None,
            )
            .await;
            assert!(status.is_success(), "{body}");
            let approval: Option<ApprovalEntry> =
                serde_json::from_value(body).unwrap();
            if let Some(approval) = approval
                && approval.state == ApprovalState::Pending
            {
                return approval;
            }
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "no pending approval for {subject_id}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    let key_a = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();
    let body = add_governance_member_as_witness(
        &client,
        &server,
        None,
        &request_data.subject_id,
        &key_a,
    )
    .await;
    let _request_data: RequestData = serde_json::from_value(body).unwrap();

    let approval_a =
        poll_pending(&client, &server, &request_data.subject_id).await;
    assert!(!approval_a.request_id.is_empty());

    // An unknown identity never matches: 409, nothing voted.
    let (status, body) = make_request(
        &client,
        &server.url(&format!("/approvals/{}", request_data.subject_id)),
        "PATCH",
        None,
        Some(json!({
            "state": "accepted",
            "expected_request_id": "no-such-request",
            "expected_version": 0,
            "expected_issued_at": 0,
        })),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body}");
    assert!(body.to_string().contains("conflict"), "{body}");

    // The consulted identity votes once.
    let vote_a = json!({
        "state": "accepted",
        "expected_request_id": approval_a.request_id,
        "expected_version": approval_a.version,
        "expected_issued_at": approval_a.request.issued_at,
    });
    let (status, first) = make_request(
        &client,
        &server.url(&format!("/approvals/{}", request_data.subject_id)),
        "PATCH",
        None,
        Some(vote_a.clone()),
    )
    .await;
    assert!(status.is_success(), "{first}");

    // Repeating the same decision on the same request is idempotent.
    let (status, second) = make_request(
        &client,
        &server.url(&format!("/approvals/{}", request_data.subject_id)),
        "PATCH",
        None,
        Some(vote_a),
    )
    .await;
    assert!(status.is_success(), "{second}");
    assert_eq!(first, second);

    // A second fact replaces the pending request: the old identity
    // must now conflict while the fresh one still votes. New member
    // name on purpose (the shared helper hardcodes "Node1").
    let key_b = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();
    let (status, body) = make_request(
        &client,
        &server.url("/requests"),
        "POST",
        None,
        Some(json!({
            "request": {
                "event": "fact",
                "data": {
                    "subject_id": request_data.subject_id,
                    "payload": {
                        "members": {
                            "add": [
                                {
                                    "name": "Node2",
                                    "key": key_b
                                }
                            ]
                        },
                        "roles": {
                            "governance": {
                                "add": {
                                    "witness": ["Node2"]
                                }
                            }
                        }
                    }
                }
            }
        })),
    )
    .await;
    assert!(status.is_success(), "governance fact failed: {body}");
    let _request_data: RequestData = serde_json::from_value(body).unwrap();

    let approval_b =
        poll_pending(&client, &server, &request_data.subject_id).await;
    assert_ne!(
        (
            approval_b.request_id.clone(),
            approval_b.version,
            approval_b.request.issued_at
        ),
        (
            approval_a.request_id.clone(),
            approval_a.version,
            approval_a.request.issued_at
        ),
        "the second fact must open a new approval collection"
    );

    let (status, body) = make_request(
        &client,
        &server.url(&format!("/approvals/{}", request_data.subject_id)),
        "PATCH",
        None,
        Some(json!({
            "state": "accepted",
            "expected_request_id": approval_a.request_id,
            "expected_version": approval_a.version,
            "expected_issued_at": approval_a.request.issued_at,
        })),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body}");

    let (status, body) = make_request(
        &client,
        &server.url(&format!("/approvals/{}", request_data.subject_id)),
        "PATCH",
        None,
        Some(json!({
            "state": "accepted",
            "expected_request_id": approval_b.request_id,
            "expected_version": approval_b.version,
            "expected_issued_at": approval_b.request.issued_at,
        })),
    )
    .await;
    assert!(status.is_success(), "{body}");
}

// --- SubjectAccess Endpoints ---
#[test(tokio::test)]
async fn test_subject_access_endpoints_deserialization() {
    // GET /governances/authorized -> Vec<String>
    // PUT /governances/{subject_id}/authorize + Json<Vec<String>> -> String
    // GET /subjects/{subject_id}/sync-peers -> HashSet<String>
    // DELETE /governances/{subject_id}/authorize -> String

    let Some((server, _dirs)) = TestServer::build(false, false, None).await
    else {
        return;
    };
    let client = Client::new();

    let (status, _body) = make_request(
        &client,
        &server.url("/governances/BvqeI4ZCxMZQWOSTVau3-PFjplI6__3EJN5qyi0XpEGY/authorize"),
        "PUT",
        None,
        Some(json!([MEMBER_PUBLIC_KEY])),
    )
    .await;
    assert!(status.is_success());

    let (status, _body) = make_request(
        &client,
        &server.url("/governances/BvqeI4ZCxMZQWOSTVau3-PFjplI6__3EJN5qyi0XpEGA/authorize"),
        "PUT",
        None,
        Some(json!([MEMBER_PUBLIC_KEY])),
    )
    .await;
    assert!(status.is_success());

    let (status, body) = make_request(
        &client,
        &server.url("/governances/authorized"),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());

    let subjects: Vec<String> = serde_json::from_value(body).unwrap();
    assert_eq!(
        BTreeSet::from_iter(subjects.iter()),
        BTreeSet::from([
            &"BvqeI4ZCxMZQWOSTVau3-PFjplI6__3EJN5qyi0XpEGA".to_string(),
            &"BvqeI4ZCxMZQWOSTVau3-PFjplI6__3EJN5qyi0XpEGY".to_string()
        ])
    );

    let (status, body) = make_request(
        &client,
        &server.url(
            "/subjects/BvqeI4ZCxMZQWOSTVau3-PFjplI6__3EJN5qyi0XpEGA/sync-peers",
        ),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());

    let public_key: HashSet<String> = serde_json::from_value(body).unwrap();
    assert_eq!(
        public_key,
        HashSet::from_iter([MEMBER_PUBLIC_KEY.to_string()])
    );

    let (status, _body) = make_request(
        &client,
        &server.url("/governances/BvqeI4ZCxMZQWOSTVau3-PFjplI6__3EJN5qyi0XpEGA/authorize"),
        "DELETE",
        None,
        None,
    )
    .await;
    assert!(status.is_success());

    let (status, body) = make_request(
        &client,
        &server.url("/governances/authorized"),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());

    let subjects: Vec<String> = serde_json::from_value(body).unwrap();
    assert_eq!(
        subjects,
        vec!["BvqeI4ZCxMZQWOSTVau3-PFjplI6__3EJN5qyi0XpEGY"]
    );
}

#[test(tokio::test)]
async fn test_sync_peers_add_and_remove_by_path() {
    // PUT two peers, DELETE one via its path parameter, GET must show only
    // the remaining one.
    let Some((server, _dirs)) = TestServer::build(false, false, None).await
    else {
        return;
    };
    let client = Client::new();
    let subject = "BvqeI4ZCxMZQWOSTVau3-PFjplI6__3EJN5qyi0XpEGA";
    let peer1 = MEMBER_PUBLIC_KEY;
    let peer2 = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let (status, body) = make_request(
        &client,
        &server.url(&format!("/subjects/{subject}/sync-peers")),
        "PUT",
        None,
        Some(json!([peer1, peer2])),
    )
    .await;
    assert!(status.is_success(), "add sync peers failed: {body}");

    let (status, body) = make_request(
        &client,
        &server.url(&format!("/subjects/{subject}/sync-peers")),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let peers: HashSet<String> = serde_json::from_value(body).unwrap();
    assert_eq!(
        peers,
        HashSet::from_iter([peer1.to_string(), peer2.clone()])
    );

    let (status, body) = make_request(
        &client,
        &server.url(&format!("/subjects/{subject}/sync-peers/{peer1}")),
        "DELETE",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "remove sync peer failed: {body}");

    let (status, body) = make_request(
        &client,
        &server.url(&format!("/subjects/{subject}/sync-peers")),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let peers: HashSet<String> = serde_json::from_value(body).unwrap();
    assert_eq!(peers, HashSet::from_iter([peer2]));
}

// --- Subject Update & Transfer Endpoints ---
#[test(tokio::test)]
async fn test_update_and_transfer_deserialization() {
    // POST /subjects/{subject_id}/update -> String
    // POST /subjects/{subject_id}/manual-distribution -> String
    // GET /pending-transfers -> Vec<TransferSubject>

    let Some((server, _dirs)) = TestServer::build(false, true, None).await
    else {
        return;
    };
    let client = Client::new();

    let body = create_governance(&client, &server, None).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    // The create request must be fully applied before operating on the
    // governance: under load the subject is not the node's owner yet and
    // follow-up requests are rejected with "not the owner of subject".
    wait_request_finish(&client, &server, None, &request_data.request_id).await;

    let (status, _body) = make_request(
        &client,
        &server.url(&format!(
            "/governances/{}/authorize",
            request_data.subject_id
        )),
        "PUT",
        None,
        Some(json!([MEMBER_PUBLIC_KEY])),
    )
    .await;
    assert!(status.is_success());

    // `strict` flag deserializes (false keeps default behavior).
    let (status, body) = make_request(
        &client,
        &server.url(&format!(
            "/subjects/{}/update?strict=false",
            request_data.subject_id
        )),
        "POST",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let res: String = serde_json::from_value(body).unwrap();
    assert!(!res.is_empty());

    let public_key = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let body = add_governance_member_as_witness(
        &client,
        &server,
        None,
        &request_data.subject_id,
        &public_key,
    )
    .await;

    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let __http_poll_started_3 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_3.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let body =
        transfer_req(&client, &server, &request_data.subject_id, &public_key)
            .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    let subject_id = request_data.subject_id.clone();
    let __http_poll_started_4 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_4.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let (status, body) = make_request(
        &client,
        &server.url(&format!(
            "/subjects/{}/manual-distribution",
            request_data.subject_id
        )),
        "POST",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let res: String = serde_json::from_value(body).unwrap();
    assert!(!res.is_empty());

    let (status, body) =
        make_request(&client, &server.url("/public-key"), "GET", None, None)
            .await;
    assert!(status.is_success());
    let owner: String = serde_json::from_value(body).unwrap();

    let (status, body) = make_request(
        &client,
        &server.url("/pending-transfers"),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let res: Vec<TransferSubject> = serde_json::from_value(body).unwrap();
    assert!(!res.is_empty());
    assert_eq!(res[0].name, Some("Governance".to_string()));
    assert_eq!(res[0].actual_owner, owner);
    assert_eq!(res[0].new_owner, public_key);
    assert_eq!(res[0].subject_id, subject_id);

    // `limit`/`offset` page, typed.
    let (status, body) = make_request(
        &client,
        &server.url("/pending-transfers?limit=10&offset=0"),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "{body}");
    let res: Vec<TransferSubject> = serde_json::from_value(body).unwrap();
    assert!(!res.is_empty());
}

// --- Gov Sub Endpoints ---
#[test(tokio::test)]
async fn test_gov_sub_deserialization() {
    // GET /governances/{governance_id}/subjects?active={bool}&schema={string} -> Vec<SubjsData>
    // GET /governances?active={bool} -> Vec<GovsData>

    let Some((server, _dirs)) = TestServer::build(false, true, None).await
    else {
        return;
    };
    let client = Client::new();

    let body = create_governance(&client, &server, None).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    let governance_id = request_data.subject_id;
    let __http_poll_started_5 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_5.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let node1_controller = KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
        .public_key()
        .to_string();

    let body =
        fact_req_schema(&client, &server, &governance_id, &node1_controller)
            .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let __http_poll_started_6 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_6.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    // SN 1 compiló Example1+Example2: el evento sirve el veredicto
    // con sus contratos y la toolchain atestiguada.
    let (status, body) = make_request(
        &client,
        &server.url(&format!("/subjects/{}/events/1", governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let event: LedgerDB = serde_json::from_value(body).unwrap();
    assert_eq!(event.sn, 1);
    match &event.event {
        RequestEventDB::GovernanceFact {
            compilation_response,
            ..
        } => match compilation_response {
            Some(CompResDB::Ok {
                contracts,
                toolchain_version,
            }) => {
                assert_eq!(contracts.len(), 2);
                assert!(contracts.contains_key("Example1"));
                assert!(contracts.contains_key("Example2"));
                assert!(!toolchain_version.is_empty());
            }
            other => panic!("unexpected compilation result: {other:?}"),
        },
        other => panic!("unexpected governance fact event: {other:?}"),
    }

    let body = create_subject(
        &client,
        &server,
        None,
        &governance_id,
        "Example1",
        "Subject1_1",
    )
    .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    let subject_id_1_1 = request_data.subject_id;

    let body = create_subject(
        &client,
        &server,
        None,
        &governance_id,
        "Example1",
        "Subject2_1",
    )
    .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    let subject_id_2_1 = request_data.subject_id;

    let body = create_subject(
        &client,
        &server,
        None,
        &governance_id,
        "Example2",
        "Subject1_2",
    )
    .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    let subject_id_1_2 = request_data.subject_id;

    let body = create_subject(
        &client,
        &server,
        None,
        &governance_id,
        "Example2",
        "Subject2_2",
    )
    .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    let subject_id_2_2 = request_data.subject_id;

    let __http_poll_started_7 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_7.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let body = eol_req(&client, &server, &subject_id_2_1).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let __http_poll_started_8 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_8.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let body = eol_req(&client, &server, &subject_id_2_2).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let __http_poll_started_9 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_9.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let (status, body) = make_request(
        &client,
        &server.url(&format!("/governances/{governance_id}/subjects")),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let res: Vec<SubjsData> = serde_json::from_value(body).unwrap();
    assert_eq!(
        BTreeSet::from_iter(res.iter()),
        BTreeSet::from([
            &SubjsData {
                namespace: String::default(),
                subject_id: subject_id_1_1.clone(),
                schema_id: SchemaType::Type("Example1".to_string()),
                active: true,
                name: Some("Subject1_1".to_string()),
                description: Some("A subject".to_string())
            },
            &SubjsData {
                namespace: String::default(),
                subject_id: subject_id_2_1.clone(),
                schema_id: SchemaType::Type("Example1".to_string()),
                active: false,
                name: Some("Subject2_1".to_string()),
                description: Some("A subject".to_string())
            },
            &SubjsData {
                namespace: String::default(),
                subject_id: subject_id_1_2.clone(),
                schema_id: SchemaType::Type("Example2".to_string()),
                active: true,
                name: Some("Subject1_2".to_string()),
                description: Some("A subject".to_string())
            },
            &SubjsData {
                namespace: String::default(),
                subject_id: subject_id_2_2.clone(),
                schema_id: SchemaType::Type("Example2".to_string()),
                active: false,
                name: Some("Subject2_2".to_string()),
                description: Some("A subject".to_string())
            },
        ])
    );

    let (status, body) = make_request(
        &client,
        &server.url(&format!(
            "/governances/{governance_id}/subjects?active=false"
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let res: Vec<SubjsData> = serde_json::from_value(body).unwrap();
    assert_eq!(
        BTreeSet::from_iter(res.iter()),
        BTreeSet::from([
            &SubjsData {
                namespace: String::default(),
                subject_id: subject_id_2_1.clone(),
                schema_id: SchemaType::Type("Example1".to_string()),
                active: false,
                name: Some("Subject2_1".to_string()),
                description: Some("A subject".to_string())
            },
            &SubjsData {
                namespace: String::default(),
                subject_id: subject_id_2_2.clone(),
                schema_id: SchemaType::Type("Example2".to_string()),
                active: false,
                name: Some("Subject2_2".to_string()),
                description: Some("A subject".to_string())
            },
        ])
    );

    let (status, body) = make_request(
        &client,
        &server.url(&format!(
            "/governances/{governance_id}/subjects?schema_id=Example1"
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let res: Vec<SubjsData> = serde_json::from_value(body).unwrap();
    assert_eq!(
        BTreeSet::from_iter(res.iter()),
        BTreeSet::from([
            &SubjsData {
                namespace: String::default(),
                subject_id: subject_id_2_1.clone(),
                schema_id: SchemaType::Type("Example1".to_string()),
                active: false,
                name: Some("Subject2_1".to_string()),
                description: Some("A subject".to_string())
            },
            &SubjsData {
                namespace: String::default(),
                subject_id: subject_id_1_1.clone(),
                schema_id: SchemaType::Type("Example1".to_string()),
                active: true,
                name: Some("Subject1_1".to_string()),
                description: Some("A subject".to_string())
            }
        ])
    );

    let (status, body) = make_request(
        &client,
        &server.url(&format!(
            "/governances/{governance_id}/subjects?active=false&schema_id=Example2"
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let res: Vec<SubjsData> = serde_json::from_value(body).unwrap();
    assert_eq!(
        BTreeSet::from_iter(res.iter()),
        BTreeSet::from([&SubjsData {
            namespace: String::default(),
            subject_id: subject_id_2_2.clone(),
            schema_id: SchemaType::Type("Example2".to_string()),
            active: false,
            name: Some("Subject2_2".to_string()),
            description: Some("A subject".to_string())
        },])
    );

    let (status, body) =
        make_request(&client, &server.url("/governances"), "GET", None, None)
            .await;
    assert!(status.is_success());
    let res: Vec<GovsData> = serde_json::from_value(body).unwrap();
    assert!(!res.is_empty());
    assert!(res[0].active);
    assert_eq!(res[0].description, Some("A governance".to_string()));
    assert_eq!(res[0].name, Some("Governance".to_string()));
    assert_eq!(res[0].governance_id, governance_id.clone());

    let (status, body) = make_request(
        &client,
        &server.url("/governances?active=false"),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let res: Vec<GovsData> = serde_json::from_value(body).unwrap();
    assert!(res.is_empty());

    let body = eol_req(&client, &server, &governance_id).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let __http_poll_started_10 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_10.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let (status, body) = make_request(
        &client,
        &server.url("/governances?active=true"),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let res: Vec<GovsData> = serde_json::from_value(body).unwrap();
    assert!(res.is_empty());

    let (status, body) = make_request(
        &client,
        &server.url("/governances?active=false"),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let res: Vec<GovsData> = serde_json::from_value(body).unwrap();
    assert!(!res.is_empty());
    assert!(!res[0].active);
    assert_eq!(res[0].description, Some("A governance".to_string()));
    assert_eq!(res[0].name, Some("Governance".to_string()));
    assert_eq!(res[0].governance_id, governance_id);

    // `limit`/`offset` page with `active`, typed.
    let (status, body) = make_request(
        &client,
        &server.url("/governances?active=false&limit=10&offset=0"),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "{body}");
    let res: Vec<GovsData> = serde_json::from_value(body).unwrap();
    assert!(!res.is_empty());

    // `limit`/`offset` page with every subject filter, typed.
    let (status, body) = make_request(
        &client,
        &server.url(&format!(
            "/governances/{governance_id}/subjects?active=false&schema_id=Example2&limit=10&offset=0"
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "{body}");
    let res: Vec<SubjsData> = serde_json::from_value(body).unwrap();
    assert_eq!(res.len(), 1);
}

// --- Event Endpoints ---
#[test(tokio::test)]
async fn test_subject_deserialization() {
    // GET /subjects/{subject_id}/events? -> PaginatorEvents
    // GET /subjects/{subject_id}/events/{sn} -> EventInfo
    // GET /subjects/{subject_id}/aborts
    // GET /subjects/{subject_id}/events-first-last?quantity={u64}&success={bool}&reverse={bool} -> Vec<EventInfo>
    // GET /subjects/{subject_id}/state -> SubjectDB

    let Some((server1, _dirs)) = TestServer::build(false, true, None).await
    else {
        return;
    };
    let client = Client::new();

    let body = create_governance(&client, &server1, None).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    let governance_id = request_data.subject_id;

    let __http_poll_started_11 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_11.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server1.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let (status, body) =
        make_request(&client, &server1.url("/peer-id"), "GET", None, None)
            .await;
    assert!(status.is_success());
    let peer_id_2: String = serde_json::from_value(body).unwrap();

    let Some((server2, _dirs)) = TestServer::build(
        false,
        true,
        Some((peer_id_2, server1.memory_port())),
    )
    .await
    else {
        return;
    };

    let (status, body) =
        make_request(&client, &server2.url("/public-key"), "GET", None, None)
            .await;
    assert!(status.is_success());
    let public_key_2: String = serde_json::from_value(body).unwrap();

    let (status, body) =
        make_request(&client, &server1.url("/public-key"), "GET", None, None)
            .await;
    assert!(status.is_success());
    let public_key_1: String = serde_json::from_value(body).unwrap();

    let (status, _body) = make_request(
        &client,
        &server2.url(&format!("/governances/{}/authorize", governance_id)),
        "PUT",
        None,
        Some(json!([public_key_1])),
    )
    .await;
    assert!(status.is_success());

    let (status, _body) = make_request(
        &client,
        &server1.url(&format!("/governances/{}/authorize", governance_id)),
        "PUT",
        None,
        Some(json!([public_key_2])),
    )
    .await;
    assert!(status.is_success());

    let body = add_governance_member_as_witness(
        &client,
        &server1,
        None,
        &governance_id,
        &public_key_2,
    )
    .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let __http_poll_started_12 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_12.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server1.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let (status, body) = make_request(
        &client,
        &server1.url(&format!("/subjects/{}/state", governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());

    let subject: SubjectDB = serde_json::from_value(body).unwrap();
    assert!(subject.active);
    assert_eq!(subject.subject_id, governance_id);
    assert_eq!(subject.governance_id, governance_id);
    assert_eq!(subject.sn, 1);
    assert_eq!(subject.schema_id, "governance");
    assert_eq!(subject.name, Some("Governance".to_string()));
    assert_eq!(subject.description, Some("A governance".to_string()));
    assert_eq!(subject.namespace, "");
    assert_eq!(subject.genesis_gov_version, 0);
    assert_eq!(subject.owner, public_key_1);
    assert_eq!(subject.creator, public_key_1);
    assert!(subject.new_owner.is_none());
    assert!(subject.properties.is_object());
    assert!(subject.properties["members"].is_object());
    assert_eq!(subject.properties["members"]["Owner"], public_key_1);
    assert_eq!(subject.properties["members"]["Node1"], public_key_2);

    let (status, body) = make_request(
        &client,
        &server2.url(&format!("/subjects/{}/state", governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());

    let subject: SubjectDB = serde_json::from_value(body).unwrap();
    assert!(subject.active);
    assert_eq!(subject.subject_id, governance_id);
    assert_eq!(subject.governance_id, governance_id);
    assert_eq!(subject.sn, 1);
    assert_eq!(subject.schema_id, "governance");
    assert_eq!(subject.name, Some("Governance".to_string()));
    assert_eq!(subject.description, Some("A governance".to_string()));
    assert_eq!(subject.namespace, "");
    assert_eq!(subject.genesis_gov_version, 0);
    assert_eq!(subject.owner, public_key_1);
    assert_eq!(subject.creator, public_key_1);
    assert!(subject.new_owner.is_none());
    assert!(subject.properties.is_object());
    assert!(subject.properties["members"].is_object());
    assert_eq!(subject.properties["members"]["Owner"], public_key_1);
    assert_eq!(subject.properties["members"]["Node1"], public_key_2);

    let body =
        transfer_req(&client, &server1, &governance_id, &public_key_2).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let __http_poll_started_13 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_13.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server1.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let (status, body) = make_request(
        &client,
        &server2.url(&format!("/subjects/{}/state", governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let subject: SubjectDB = serde_json::from_value(body).unwrap();
    assert_eq!(subject.sn, 2);

    let body = reject_req(&client, &server2, &governance_id).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let __http_poll_started_14 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_14.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server2.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let (status, body) = make_request(
        &client,
        &server1.url(&format!("/subjects/{}/update", governance_id)),
        "POST",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let res: String = serde_json::from_value(body).unwrap();
    assert!(!res.is_empty());

    let (status, body) = make_request(
        &client,
        &server1.url(&format!("/subjects/{}/state", governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let subject: SubjectDB = serde_json::from_value(body).unwrap();
    assert_eq!(subject.sn, 3);

    let body =
        transfer_req(&client, &server1, &governance_id, &public_key_2).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let __http_poll_started_15 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_15.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server1.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let (status, body) = make_request(
        &client,
        &server2.url(&format!("/subjects/{}/state", governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let subject: SubjectDB = serde_json::from_value(body).unwrap();
    assert_eq!(subject.sn, 4);

    let body = confirm_req(&client, &server2, &governance_id).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let __http_poll_started_16 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_16.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server2.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let (status, body) = make_request(
        &client,
        &server2.url(&format!("/subjects/{}/state", governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let subject: SubjectDB = serde_json::from_value(body).unwrap();
    assert_eq!(subject.sn, 5);

    let body = eol_req(&client, &server2, &governance_id).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();

    let __http_poll_started_17 = std::time::Instant::now();
    loop {
        assert!(
            __http_poll_started_17.elapsed() < Duration::from_secs(180),
            "HTTP poll condition not reached in time"
        );
        let (status, body) = make_request(
            &client,
            &server2.url(&format!("/requests/{}", request_data.request_id)),
            "GET",
            None,
            None,
        )
        .await;

        assert!(status.is_success());
        if body["state"] == format!("{}", RequestState::Finish) {
            break;
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
    }

    let (status, body) = make_request(
        &client,
        &server2.url(&format!("/subjects/{}/state", governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let subject: SubjectDB = serde_json::from_value(body).unwrap();
    assert_eq!(subject.sn, 6);
    assert!(!subject.active);

    // events/{subject_id}?quantity={u64}&page={u64}&reverse={bool} -> PaginatorEvents
    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events?quantity=1&page=3",
            governance_id
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());

    let paginator: PaginatorEvents = serde_json::from_value(body).unwrap();
    assert_eq!(paginator.paginator.next, Some(4));
    assert_eq!(paginator.paginator.prev, Some(2));
    assert_eq!(paginator.paginator.pages, 7);

    let (status, body) = make_request(
        &client,
        &server2.url(&format!("/subjects/{}/events", governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());

    let paginator: PaginatorEvents = serde_json::from_value(body).unwrap();
    assert_eq!(paginator.paginator.next, None);
    assert_eq!(paginator.paginator.prev, None);
    assert_eq!(paginator.paginator.pages, 1);

    let (status, body) = make_request(
        &client,
        &server2
            .url(&format!("/subjects/{}/events?reverse=true", governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());

    let paginator_reverse: PaginatorEvents =
        serde_json::from_value(body).unwrap();
    assert_eq!(paginator_reverse.paginator.next, None);
    assert_eq!(paginator_reverse.paginator.prev, None);
    assert_eq!(paginator_reverse.paginator.pages, 1);

    assert_eq!(paginator_reverse.events.len(), 7);
    assert_eq!(paginator_reverse.events[0].subject_id, governance_id);
    assert_eq!(paginator_reverse.events[0].sn, 6);
    assert_eq!(paginator_reverse.events[0].event_type.to_string(), "eol");

    assert_eq!(paginator_reverse.events[1].subject_id, governance_id);
    assert_eq!(paginator_reverse.events[1].sn, 5);
    assert_eq!(
        paginator_reverse.events[1].event_type.to_string(),
        "confirm"
    );

    assert_eq!(paginator_reverse.events[2].subject_id, governance_id);
    assert_eq!(paginator_reverse.events[2].sn, 4);
    assert_eq!(
        paginator_reverse.events[2].event_type.to_string(),
        "transfer"
    );
    assert_eq!(paginator_reverse.events[3].event_type.to_string(), "reject");
    assert_eq!(paginator_reverse.events[4].subject_id, governance_id);
    assert_eq!(paginator_reverse.events[4].sn, 2);
    assert_eq!(
        paginator_reverse.events[4].event_type.to_string(),
        "transfer"
    );

    assert_eq!(paginator_reverse.events[5].subject_id, governance_id);
    assert_eq!(paginator_reverse.events[5].sn, 1);
    assert_eq!(paginator_reverse.events[5].event_type.to_string(), "fact");
    // SN 1 solo añade un witness: no compila, el campo viaja como
    // nulo y deserializa sin error.
    match &paginator_reverse.events[5].event {
        RequestEventDB::GovernanceFact {
            compilation_response,
            ..
        } => assert!(
            compilation_response.is_none(),
            "witness-only fact runs no compilation: {compilation_response:?}"
        ),
        other => panic!("unexpected governance fact event: {other:?}"),
    }

    assert_eq!(paginator_reverse.events[6].subject_id, governance_id);
    assert_eq!(paginator_reverse.events[6].sn, 0);
    assert_eq!(paginator_reverse.events[6].event_type.to_string(), "create");

    // GET /event/{subject_id}?sn={u64} -> EventInfo
    let (status, body) = make_request(
        &client,
        &server2.url(&format!("/subjects/{}/events/2", governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let event: LedgerDB = serde_json::from_value(body).unwrap();

    assert_eq!(event.subject_id, governance_id);
    assert_eq!(event.sn, 2);
    assert_eq!(event.event_type.to_string(), "transfer");

    // GET /events-first-last/{subject_id}?quantity={u64}&success={bool}&reverse={bool} -> Vec<EventInfo>
    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events-first-last?quantity=2&reverse=true",
            governance_id
        )),
        "GET",
        None,
        None,
    )
    .await;

    assert!(status.is_success());
    let events: Vec<LedgerDB> = serde_json::from_value(body).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].subject_id, governance_id);
    assert_eq!(events[0].sn, 6);
    assert_eq!(events[0].event_type.to_string(), "eol");

    assert_eq!(events[1].subject_id, governance_id);
    assert_eq!(events[1].sn, 5);
    assert_eq!(events[1].event_type.to_string(), "confirm");

    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events-first-last?quantity=2",
            governance_id
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let events: Vec<LedgerDB> = serde_json::from_value(body).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].subject_id, governance_id);
    assert_eq!(events[0].sn, 0);
    assert_eq!(events[0].event_type.to_string(), "create");

    assert_eq!(events[1].subject_id, governance_id);
    assert_eq!(events[1].sn, 1);
    assert_eq!(events[1].event_type.to_string(), "fact");

    // Test date filters deserialization with a future date that returns no events
    let future_date = "2099-01-01T00:00:00Z";

    // event_request_ts_from with future date -> no events
    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events?event_request_ts_from={}",
            governance_id, future_date
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    assert_eq!(body["events"], serde_json::Value::Array(vec![]));

    // event_ledger_ts_from with future date -> no events
    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events?event_ledger_ts_from={}",
            governance_id, future_date
        )),
        "GET",
        None,
        None,
    )
    .await;

    assert!(status.is_success());
    assert_eq!(body["events"], serde_json::Value::Array(vec![]));

    // sink_ts_from with future date -> no events
    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events?sink_ts_from={}",
            governance_id, future_date
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    assert_eq!(body["events"], serde_json::Value::Array(vec![]));

    // event_request_ts_to in the past -> no events
    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events?event_request_ts_to=2000-01-01T00:00:00Z",
            governance_id
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    assert_eq!(body["events"], serde_json::Value::Array(vec![]));

    // Range covering the events -> all 7 events are returned
    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events?event_request_ts_from=2000-01-01T00:00:00Z&event_request_ts_to={}",
            governance_id, future_date
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success());
    let paginator: PaginatorEvents = serde_json::from_value(body).unwrap();
    assert_eq!(paginator.events.len(), 7);

    // Invalid ISO 8601 timestamp -> 400 Bad Request
    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events?event_request_ts_from=not-a-date",
            governance_id
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, 400, "invalid timestamp must be rejected: {body}");

    // Remaining `*_to` filters, each excluding every event.
    for filter in [
        "event_ledger_ts_to=2000-01-01T00:00:00Z",
        "sink_ts_to=2000-01-01T00:00:00Z",
    ] {
        let (status, body) = make_request(
            &client,
            &server2
                .url(&format!("/subjects/{}/events?{}", governance_id, filter)),
            "GET",
            None,
            None,
        )
        .await;
        assert!(status.is_success(), "{filter}: {body}");
        assert_eq!(
            body["events"],
            serde_json::Value::Array(vec![]),
            "{filter}"
        );
    }

    // Full range with every filter at once -> all 7 events, typed.
    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events?quantity=100&event_request_ts_from=2000-01-01T00:00:00Z&event_request_ts_to={}&event_ledger_ts_from=2000-01-01T00:00:00Z&event_ledger_ts_to={}&sink_ts_from=2000-01-01T00:00:00Z&sink_ts_to={}",
            governance_id, future_date, future_date, future_date
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "{body}");
    let paginator: PaginatorEvents = serde_json::from_value(body).unwrap();
    assert_eq!(paginator.events.len(), 7);

    // `event_type` filter -> only the fact, typed.
    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events?event_type=fact",
            governance_id
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "{body}");
    let paginator: PaginatorEvents = serde_json::from_value(body).unwrap();
    assert_eq!(paginator.events.len(), 1);
    assert_eq!(paginator.events[0].sn, 1);

    // `events-first-last` with `event_type` -> only the fact, typed.
    let (status, body) = make_request(
        &client,
        &server2.url(&format!(
            "/subjects/{}/events-first-last?quantity=7&event_type=fact",
            governance_id
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "{body}");
    let events: Vec<LedgerDB> = serde_json::from_value(body).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].sn, 1);

    // `aborts` with every variable, typed (no aborts here, but the
    // shape must deserialize; the request id is real but never
    // aborted, so it matches nothing).
    for query in [
        "quantity=10&page=1".to_owned(),
        "quantity=10&page=1&reverse=true".to_owned(),
        format!(
            "request_id={}&sn=999999&quantity=10&page=1&reverse=true",
            request_data.request_id
        ),
    ] {
        let (status, body) = make_request(
            &client,
            &server2
                .url(&format!("/subjects/{}/aborts?{}", governance_id, query)),
            "GET",
            None,
            None,
        )
        .await;
        assert!(status.is_success(), "{query}: {body}");
        let paginator: PaginatorAborts = serde_json::from_value(body).unwrap();
        assert!(paginator.events.is_empty(), "{query}");
    }

    // `watchdog/incidents` with every variable, typed (nominal
    // operation never fires, but the shape must deserialize).
    let (status, body) = make_request(
        &client,
        &server2.url(
            "/watchdog/incidents?phase=compilation&from_nanos=0&to_nanos=4102444800000000000&limit=10",
        ),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "{body}");
    let incidents: Vec<WatchdogIncidentRow> =
        serde_json::from_value(body).unwrap();
    assert!(incidents.is_empty());
}

/// The shared query cap (`MAX_QUERY_LIMIT` = 1000) is enforced end-to-end:
/// quantities above it are rejected with 400 before any database read, on
/// every paginated events endpoint.
#[test(tokio::test)]
async fn test_events_query_quantity_cap_is_enforced() {
    let Some((server, _dirs)) = TestServer::build(false, true, None).await
    else {
        return;
    };
    let client = Client::new();

    let body = create_governance(&client, &server, None).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    let governance_id = request_data.subject_id;
    wait_request_finish(&client, &server, None, &request_data.request_id).await;

    for path in [
        format!("/subjects/{governance_id}/events?quantity=1001"),
        format!("/subjects/{governance_id}/events-first-last?quantity=1001"),
        format!("/subjects/{governance_id}/aborts?quantity=1001"),
    ] {
        let (status, body) =
            make_request(&client, &server.url(&path), "GET", None, None).await;
        assert_eq!(
            status, 400,
            "quantity over the cap must be rejected on {path}: {body}"
        );
    }

    // The cap itself is accepted on every endpoint. The events
    // projection in the external database is written asynchronously
    // once the request finishes, so the read polls until it lands,
    // like every downstream-state helper does.
    for path in [
        format!("/subjects/{governance_id}/events?quantity=1000"),
        format!("/subjects/{governance_id}/events-first-last?quantity=1000"),
        format!("/subjects/{governance_id}/aborts?quantity=1000"),
    ] {
        let mut last_body = Value::Null;
        let mut success = false;
        for _ in 0..40 {
            let (status, body) =
                make_request(&client, &server.url(&path), "GET", None, None)
                    .await;
            if status.is_success() {
                success = true;
                break;
            }
            last_body = body;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(
            success,
            "the cap itself must be accepted on {path}: {last_body}"
        );
    }
}

#[test(tokio::test)]
async fn test_sink_events_deserialization_includes_failed_governance_events() {
    let Some((server1, _dirs1)) = TestServer::build(false, true, None).await
    else {
        return;
    };
    let client = Client::new();

    let body = create_governance(&client, &server1, None).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    let governance_id = request_data.subject_id.clone();
    wait_request_finish(&client, &server1, None, &request_data.request_id)
        .await;

    let (status, body) =
        make_request(&client, &server1.url("/peer-id"), "GET", None, None)
            .await;
    assert!(status.is_success(), "{body}");
    let bootstrap_peer_id: String = serde_json::from_value(body).unwrap();

    let Some((server2, _dirs2)) = TestServer::build(
        false,
        true,
        Some((bootstrap_peer_id, server1.memory_port())),
    )
    .await
    else {
        return;
    };

    let (status, body) =
        make_request(&client, &server2.url("/public-key"), "GET", None, None)
            .await;
    assert!(status.is_success(), "{body}");
    let public_key_2: String = serde_json::from_value(body).unwrap();

    let (status, body) =
        make_request(&client, &server1.url("/public-key"), "GET", None, None)
            .await;
    assert!(status.is_success(), "{body}");
    let public_key_1: String = serde_json::from_value(body).unwrap();

    let (status, body) = make_request(
        &client,
        &server2.url(&format!("/governances/{}/authorize", governance_id)),
        "PUT",
        None,
        Some(json!([public_key_1])),
    )
    .await;
    assert!(status.is_success(), "{body}");

    let (status, body) = make_request(
        &client,
        &server1.url(&format!("/governances/{}/authorize", governance_id)),
        "PUT",
        None,
        Some(json!([public_key_2.clone()])),
    )
    .await;
    assert!(status.is_success(), "{body}");

    let body = add_governance_member_as_witness(
        &client,
        &server1,
        None,
        &governance_id,
        &public_key_2,
    )
    .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    wait_request_finish(&client, &server1, None, &request_data.request_id)
        .await;

    let body = add_governance_member_as_witness(
        &client,
        &server1,
        None,
        &governance_id,
        &public_key_2,
    )
    .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    wait_request_finish(&client, &server1, None, &request_data.request_id)
        .await;

    let body =
        transfer_req(&client, &server1, &governance_id, &public_key_1).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    wait_request_finish(&client, &server1, None, &request_data.request_id)
        .await;

    let body =
        transfer_req(&client, &server1, &governance_id, &public_key_2).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    wait_request_finish(&client, &server1, None, &request_data.request_id)
        .await;

    let mut transfer_visible_in_server2 = false;
    for _ in 0..60 {
        let (status, body) = make_request(
            &client,
            &server2.url(&format!("/subjects/{}/state", governance_id)),
            "GET",
            None,
            None,
        )
        .await;
        assert!(status.is_success(), "{body}");
        if body["new_owner"] == json!(public_key_2) {
            transfer_visible_in_server2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(transfer_visible_in_server2);

    let (status, body) = make_request(
        &client,
        &server2.url("/requests"),
        "POST",
        None,
        Some(json!({
            "request": {
                "event": "confirm",
                "data": {
                    "subject_id": governance_id,
                    "name_old_owner": "Owner"
                }
            }
        })),
    )
    .await;
    assert!(status.is_success(), "{body}");
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    wait_request_finish(&client, &server2, None, &request_data.request_id)
        .await;

    let mut sink_page = None;
    for _ in 0..60 {
        let (status, body) = make_request(
            &client,
            &server2.url(&format!("/subjects/{}/sink-events", governance_id)),
            "GET",
            None,
            None,
        )
        .await;
        assert!(status.is_success(), "{body}");
        let page: SinkEventsPage = serde_json::from_value(body).unwrap();

        let has_failed_fact = page.events.iter().any(|event| {
            matches!(
                &event.payload,
                DataToSinkEvent::FactFull {
                    success: false,
                    payload: _,
                    patch: None,
                    error: Some(_),
                    ..
                }
            )
        });
        let has_failed_transfer = page.events.iter().any(|event| {
            matches!(
                &event.payload,
                DataToSinkEvent::Transfer {
                    success: false,
                    error: Some(_),
                    ..
                }
            )
        });
        let has_failed_confirm = page.events.iter().any(|event| {
            matches!(
                &event.payload,
                DataToSinkEvent::Confirm {
                    success: false,
                    patch: None,
                    error: Some(_),
                    ..
                }
            )
        });

        if has_failed_fact && has_failed_transfer && has_failed_confirm {
            sink_page = Some(page);
            break;
        }

        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let sink_page =
        sink_page.expect("sink page did not include failed governance events");

    assert!(sink_page.events.len() >= 5);
}

#[test(tokio::test)]
async fn test_sink_events_deserialization_includes_failed_tracker_fact() {
    let Some((server, _dirs)) = TestServer::build(false, true, None).await
    else {
        return;
    };
    let client = Client::new();

    let body = create_governance(&client, &server, None).await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    let governance_id = request_data.subject_id.clone();
    wait_request_finish(&client, &server, None, &request_data.request_id).await;

    let tracker_member_key =
        KeyPair::Ed25519(Ed25519Signer::generate().unwrap())
            .public_key()
            .to_string();
    let body = add_example_schema_to_governance(
        &client,
        &server,
        None,
        &governance_id,
        &tracker_member_key,
    )
    .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    wait_request_finish(&client, &server, None, &request_data.request_id).await;

    let body = create_subject(
        &client,
        &server,
        None,
        &governance_id,
        "Example1",
        "Tracker Subject",
    )
    .await;
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    let tracker_id = request_data.subject_id.clone();
    wait_request_finish(&client, &server, None, &request_data.request_id).await;

    let (status, body) = make_request(
        &client,
        &server.url("/requests"),
        "POST",
        None,
        Some(json!({
            "request": {
                "event": "fact",
                "data": {
                    "subject_id": tracker_id,
                    "viewpoints": [],
                    "payload": {
                        "InvalidPayload": {
                            "data": 1
                        }
                    }
                }
            }
        })),
    )
    .await;
    assert!(status.is_success(), "{body}");
    let request_data: RequestData = serde_json::from_value(body).unwrap();
    wait_request_finish(&client, &server, None, &request_data.request_id).await;

    let (status, body) = make_request(
        &client,
        &server.url(&format!("/subjects/{}/sink-events", tracker_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "{body}");
    let sink_page: SinkEventsPage = serde_json::from_value(body).unwrap();

    assert!(sink_page.events.iter().any(|event| {
        matches!(
            &event.payload,
            DataToSinkEvent::FactFull {
                success: false,
                payload: _,
                patch: None,
                error: Some(_),
                ..
            }
        )
    }));
}

// --- System Info Endpoints ---
#[test(tokio::test)]
async fn test_system_info_deserialization() {
    // GET /public-key -> String
    // GET /peer-id -> String
    // GET /config -> ConfigHttp
    // GET /keys -> Binary (application/pkcs8)

    let Some((server, dirs)) = TestServer::build(false, false, None).await
    else {
        return;
    };
    let client = Client::new();

    let (status, body) =
        make_request(&client, &server.url("/public-key"), "GET", None, None)
            .await;
    assert!(status.is_success());
    let public_key: String = serde_json::from_value(body).unwrap();

    // PEER-ID
    let (status, body) =
        make_request(&client, &server.url("/peer-id"), "GET", None, None).await;
    assert!(status.is_success());
    let peer_id: String = serde_json::from_value(body).unwrap();

    assert!(!peer_id.is_empty(), "Peer ID should not be empty");
    assert!(!public_key.is_empty(), "Controller ID should not be empty");

    // Verify they are different (peer-id and controller-id should be different)
    assert_ne!(
        peer_id.to_string(),
        public_key.to_string(),
        "Peer ID and Controller ID should be different"
    );

    // CONFIG
    let (status, body) =
        make_request(&client, &server.url("/config"), "GET", None, None).await;
    assert!(status.is_success());
    // The superadmin bootstrap username must never be exposed through the API
    assert!(
        body.pointer("/auth/superadmin").is_none(),
        "superadmin username must not leak in /config response: {body}"
    );
    assert_eq!(
        body.pointer("/auth/superadmin_configured"),
        Some(&serde_json::Value::Bool(true)),
        "/config must only report whether a superadmin is configured"
    );
    let config: ConfigHttp = serde_json::from_value(body).unwrap();

    let expected_contracts_path = dirs[2].path().to_string_lossy().to_string();
    let expected_keys_path = dirs[3].path().to_string_lossy().to_string();
    let expected_auth_db_path = dirs[4].path().to_string_lossy().to_string();
    let expected_listen_address = format!("/memory/{}", server.memory_port());

    assert_eq!(config.node.keypair_algorithm, KeyPairAlgorithmHttp::Ed25519);
    #[cfg(feature = "sqlite")]
    {
        assert_eq!(config.node.internal_db.db, "Sqlite");
    }
    #[cfg(feature = "rocksdb")]
    {
        assert_eq!(config.node.internal_db.db, "Rocksdb");
    }
    assert_eq!(config.node.external_db.db, "Sqlite");
    assert_eq!(config.node.hash_algorithm, HashAlgorithmHttp::Blake3);

    assert_eq!(config.node.tracking_size, 200);
    assert!(config.node.is_service);
    assert_eq!(config.node.sync.ledger_batch_size, 100);
    assert_eq!(config.node.sync.governance.interval_secs, 60);
    assert_eq!(config.node.sync.governance.sample_size, 3);
    assert_eq!(config.node.sync.governance.response_timeout_secs, 10);
    assert_eq!(config.node.sync.tracker.interval_secs, 30);
    assert_eq!(config.node.sync.tracker.page_size, 50);
    assert_eq!(config.node.sync.tracker.response_timeout_secs, 10);
    assert_eq!(config.node.sync.tracker.update_batch_size, 2);
    assert_eq!(config.node.sync.tracker.update_timeout_secs, 10);
    assert_eq!(config.node.sync.update.round_retry_interval_secs, 8);
    assert_eq!(config.node.sync.update.max_round_retries, 3);
    assert_eq!(config.node.sync.update.witness_retry_count, 1);
    assert_eq!(config.node.sync.update.witness_retry_interval_secs, 5);
    assert_eq!(config.node.sync.reboot.stability_check_interval_secs, 5);
    assert_eq!(config.node.sync.reboot.stability_check_max_retries, 3);
    assert_eq!(
        config.node.sync.reboot.diff_retry_schedule_secs,
        vec![10, 20, 30, 60]
    );
    assert_eq!(
        config.node.sync.reboot.timeout_retry_schedule_secs,
        vec![5, 5, 5, 5]
    );

    assert_eq!(config.node.contracts_path, expected_contracts_path);
    assert!(!config.node.always_accept);

    assert_eq!(config.node.network.node_type, NodeTypeHttp::Bootstrap);
    assert_eq!(
        config.node.network.listen_addresses,
        vec![expected_listen_address]
    );
    assert!(config.node.network.external_addresses.is_empty());
    assert!(config.node.network.boot_nodes.is_empty());
    assert!(config.node.network.routing.dht_random_walk);
    assert_eq!(config.node.network.routing.discovery_only_if_under_num, 25);
    assert!(!config.node.network.routing.allow_private_address_in_dht);
    assert!(!config.node.network.routing.allow_dns_address_in_dht);
    assert!(!config.node.network.routing.allow_loop_back_address_in_dht);
    assert!(config.node.network.routing.kademlia_disjoint_query_paths);
    assert!(!config.node.network.control_list.enable);
    assert!(config.node.network.control_list.allow_list.is_empty());
    assert!(config.node.network.control_list.block_list.is_empty());
    assert!(
        config
            .node
            .network
            .control_list
            .service_allow_list
            .is_empty()
    );
    assert!(
        config
            .node
            .network
            .control_list
            .service_block_list
            .is_empty()
    );
    assert_eq!(config.node.network.control_list.interval_request_secs, 60);

    assert_eq!(config.keys_path, expected_keys_path);
    assert!(config.logging.output.stdout);
    assert!(!config.logging.output.file);
    assert!(!config.logging.output.api);
    assert!(config.logging.api_url.is_none());
    assert_eq!(config.logging.file_path, "/logs");
    assert_eq!(config.logging.rotation, LoggingRotationHttp::Size);
    assert_eq!(config.logging.max_size, 104_857_600);
    assert_eq!(config.logging.max_files, 3);

    assert!(config.sink.sinks.is_empty());

    assert!(!config.auth.enable);
    assert_eq!(config.auth.database_path, expected_auth_db_path);
    assert!(config.auth.superadmin_configured);
    assert_eq!(config.auth.api_key.default_ttl_seconds, 3600);
    assert_eq!(config.auth.api_key.max_keys_per_user, 20);
    assert_eq!(config.auth.lockout.max_attempts, 3);
    assert_eq!(config.auth.lockout.duration_seconds, 60);
    assert!(config.auth.rate_limit.enable);
    assert_eq!(config.auth.rate_limit.window_seconds, 60);
    assert_eq!(config.auth.rate_limit.max_requests, 10000);
    assert!(config.auth.rate_limit.limit_by_key);
    assert!(config.auth.rate_limit.limit_by_ip);
    assert_eq!(config.auth.rate_limit.cleanup_interval_seconds, 1800);
    assert!(config.auth.session.audit_enable);
    assert_eq!(config.auth.session.audit_retention_days, 30);

    assert_eq!(config.http.http_address, "0.0.0.0:3000");
    assert!(config.http.https_address.is_none());
    assert!(config.http.https_cert_path.is_none());
    assert!(config.http.https_private_key_path.is_none());
    assert!(!config.http.enable_doc);

    // Self-signed cert defaults
    assert!(!config.http.self_signed_cert.enabled);
    assert_eq!(config.http.self_signed_cert.common_name, "localhost");
    assert_eq!(
        config.http.self_signed_cert.san,
        vec!["127.0.0.1".to_string(), "::1".to_string()]
    );
    assert_eq!(config.http.self_signed_cert.validity_days, 365);
    assert_eq!(config.http.self_signed_cert.renew_before_days, 30);
    assert_eq!(config.http.self_signed_cert.check_interval_secs, 3600);

    // CORS defaults (not set in test config → defaults)
    assert!(config.http.cors.enabled);
    assert!(!config.http.cors.allow_any_origin);
    assert!(config.http.cors.allowed_origins.is_empty());
    assert!(!config.http.cors.allow_credentials);

    // Proxy defaults (not set in test config → defaults)
    assert!(config.http.proxy.trusted_proxies.is_empty());
    assert!(config.http.proxy.trust_x_forwarded_for);
    assert!(config.http.proxy.trust_x_real_ip);

    // DB durability defaults
    assert!(!config.node.internal_db.durability);
    assert!(!config.node.external_db.durability);

    // Node spec: not set → None
    assert!(config.node.spec.is_none());

    // Network buffer/message limits defaults
    assert_eq!(
        config.node.network.memory_limits,
        MemoryLimitsConfigHttp::Disabled
    );
    assert_eq!(config.node.network.max_app_message_bytes, 1_048_576);
    assert_eq!(
        config.node.network.max_pending_inbound_bytes_per_peer,
        8_388_608
    );
    assert_eq!(
        config.node.network.max_pending_outbound_bytes_per_peer,
        8_388_608
    );
    assert_eq!(
        config.node.network.max_pending_inbound_bytes_total,
        128 * 1024 * 1024
    );
    assert_eq!(
        config.node.network.max_pending_outbound_bytes_total,
        128 * 1024 * 1024
    );
    assert_eq!(config.node.network.max_pending_messages_per_peer, 100);

    // Control list timeout/concurrency defaults
    assert_eq!(config.node.network.control_list.request_timeout_secs, 5);
    assert_eq!(config.node.network.control_list.max_concurrent_requests, 8);

    // Auth durability default
    assert!(!config.auth.durability);

    // API key prefix default (not set in test config → default "ave_node_")
    assert_eq!(config.auth.api_key.prefix, "ave_node_");

    // Rate limit sensitive endpoints: explicitly set to empty in test config
    assert!(config.auth.rate_limit.sensitive_endpoints.is_empty());

    // Session audit max entries: explicitly set in test config
    assert_eq!(config.auth.session.audit_max_entries, 1_000_000);
}

#[test]
fn test_sink_server_http_fields() {
    use ave_http::config_types::{SinkServerHttp, SinkTransportConfigHttp};

    // Verify SinkServerHttp has all expected fields by deserializing from JSON
    let json = serde_json::json!({
        "server": "TestSink",
        "events": ["Create", "Transfer"],
        "transport": {
            "type": "http",
            "url": "https://test.sink",
            "auth": { "type": "oauth2", "auth_url": "https://auth", "username": "u" },
            "connect_timeout_ms": 5000,
            "request_timeout_ms": 30000,
            "max_retries": 5
        }
    });

    let http: SinkServerHttp = serde_json::from_value(json).unwrap();

    assert_eq!(http.server, "TestSink");
    let transport = match &http.transport {
        SinkTransportConfigHttp::Http(t) => t,
        SinkTransportConfigHttp::Kafka(_)
        | SinkTransportConfigHttp::Grpc(_) => {
            panic!("expected http transport")
        }
    };
    assert_eq!(transport.url, "https://test.sink");
    assert!(transport.auth.is_some());
    assert_eq!(transport.connect_timeout_ms, 5000);
    assert_eq!(transport.request_timeout_ms, 30000);
    assert_eq!(transport.max_retries, 5);

    // Verify minimal deserialization
    let json2 = serde_json::json!({
        "server": "S2",
        "events": [],
        "transport": {
            "type": "http",
            "url": "https://s2",
            "connect_timeout_ms": 2000,
            "request_timeout_ms": 10000,
            "max_retries": 3
        }
    });

    let http2: SinkServerHttp = serde_json::from_value(json2).unwrap();
    assert_eq!(http2.server, "S2");
    let transport2 = match &http2.transport {
        SinkTransportConfigHttp::Http(t) => t,
        SinkTransportConfigHttp::Kafka(_)
        | SinkTransportConfigHttp::Grpc(_) => {
            panic!("expected http transport")
        }
    };
    assert!(transport2.auth.is_none());
}

#[test]
fn bridge_info_tests_cover_declared_main_http_routes() {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        let Some((server, _dirs)) =
            TestServer::build(false, false, None).await
        else {
            panic!("test server build failed");
        };
        let client = Client::new();

        for (method, path) in server_main_route_catalog() {
            let materialized = materialize_role_test_path(&method, &path);
            assert!(
                !materialized.contains('{'),
                "bridge_info route still has unresolved placeholders: {method} {path} -> {materialized}"
            );
            let http_method = method.to_ascii_uppercase();

            let (status, body) = make_request(
                &client,
                &server.url(&materialized),
                &http_method,
                None,
                role_test_request_body(&method, &path),
            )
            .await;

            assert_ne!(
                status,
                reqwest::StatusCode::METHOD_NOT_ALLOWED,
                "main route not mounted for {method} {path}: {body}"
            );
            assert!(
                status != reqwest::StatusCode::INTERNAL_SERVER_ERROR
                    && status != reqwest::StatusCode::BAD_GATEWAY,
                "main route crashed for {method} {path}: {body}"
            );
        }
    });
}

#[test]
fn openapi_json_snapshot_is_up_to_date() {
    let generated: Value =
        serde_json::from_str(&ApiDoc::openapi().to_pretty_json().unwrap())
            .unwrap();
    let committed: Value =
        serde_json::from_str(include_str!("../openapi.json")).unwrap();
    assert_eq!(
        generated, committed,
        "http/openapi.json is stale; regenerate it with \
         `cargo run -p ave-http --example dump_openapi > http/openapi.json`"
    );
}

/// Path parameter names may differ between the route catalog and the
/// OpenAPI document (`{key_id}` vs `{id}`); compare shapes, not names
fn normalize_route_path(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if segment.starts_with('{') && segment.ends_with('}') {
                "{}"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[test]
fn openapi_covers_every_declared_route() {
    let mut catalog = server_main_route_catalog();
    catalog.extend(server_auth_route_catalog());
    catalog.extend(server_public_auth_route_catalog());

    let spec = ApiDoc::openapi();
    let mut documented = BTreeSet::new();
    for (path, item) in &spec.paths.paths {
        for (method, operation) in [
            ("get", &item.get),
            ("post", &item.post),
            ("put", &item.put),
            ("delete", &item.delete),
            ("patch", &item.patch),
        ] {
            if operation.is_some() {
                documented
                    .insert((method.to_string(), normalize_route_path(path)));
            }
        }
    }

    let declared: BTreeSet<(String, String)> = catalog
        .iter()
        .map(|(method, path)| (method.clone(), normalize_route_path(path)))
        .collect();

    let missing: Vec<_> = declared.difference(&documented).collect();
    assert!(
        missing.is_empty(),
        "routes missing from the OpenAPI document: {missing:?}"
    );

    let stale: Vec<_> = documented.difference(&declared).collect();
    assert!(
        stale.is_empty(),
        "OpenAPI documents routes that are not mounted: {stale:?}"
    );
}

#[test(tokio::test)]
async fn test_actor_tree_snapshot_filter_and_truncation() {
    // GET /actor-tree -> full pre-order snapshot; ?subject= prunes
    // to matching subtrees; ?limit= truncates with a flag.
    let Some((server, _dirs)) = TestServer::build(false, false, None).await
    else {
        return;
    };
    let client = Client::new();

    let (status, body) =
        make_request(&client, &server.url("/actor-tree"), "GET", None, None)
            .await;
    assert!(status.is_success(), "GET /actor-tree failed: {body}");
    let total = body
        .pointer("/total")
        .and_then(serde_json::Value::as_u64)
        .unwrap();
    let nodes = body
        .pointer("/nodes")
        .and_then(serde_json::Value::as_array)
        .unwrap();
    assert!(!nodes.is_empty(), "a live node serves its own tree");
    assert_eq!(body.pointer("/truncated"), Some(&json!(false)));
    assert_eq!(total, nodes.len() as u64);
    for node in nodes {
        let path = node.pointer("/path").and_then(Value::as_str).unwrap();
        assert!(path.starts_with("/user/"), "unexpected path: {path}");
        let actor_type =
            node.pointer("/actor_type").and_then(Value::as_str).unwrap();
        assert!(!actor_type.is_empty(), "type missing at {path}");
    }
    assert_eq!(nodes[0].pointer("/depth"), Some(&json!(0)));

    // Truncation keeps the pre-order head and flags the cut.
    let (status, body) = make_request(
        &client,
        &server.url("/actor-tree?limit=1"),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "truncated tree failed: {body}");
    assert_eq!(body.pointer("/truncated"), Some(&json!(true)));
    assert_eq!(body.pointer("/total"), Some(&json!(total)));
    assert_eq!(
        body.pointer("/nodes")
            .and_then(Value::as_array)
            .unwrap()
            .len(),
        1
    );

    // Subject pruning: unknown ids find no subtree (URL-safe
    // base64 without padding, 32 zero bytes: valid shape).
    let unknown = "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let url = reqwest::Url::parse_with_params(
        &server.url("/actor-tree"),
        &[("subject", unknown)],
    )
    .unwrap();
    let (status, _) =
        make_request(&client, url.as_str(), "GET", None, None).await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);

    // ...and malformed ones are rejected.
    let (status, _) = make_request(
        &client,
        &server.url("/actor-tree?subject=!!!"),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);

    // Degenerate values are rejected, never served partial.
    for bad in ["limit=0", "limit=5001"] {
        let (status, _) = make_request(
            &client,
            &server.url(&format!("/actor-tree?{bad}")),
            "GET",
            None,
            None,
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[test(tokio::test)]
async fn test_sync_lift_round_trip() {
    // POST /subjects/{id}/sync-lift lifts the tracker through boot
    // healing and releases it; unknown ids (and governance ids,
    // which boot with the node) report not found.
    let Some((server, _dirs)) = TestServer::build(false, false, None).await
    else {
        return;
    };
    let client = Client::new();
    let subject = "BvqeI4ZCxMZQWOSTVau3-PFjplI6__3EJN5qyi0XpEGA";

    let (status, _) = make_request(
        &client,
        &server.url(&format!("/subjects/{subject}/sync-lift")),
        "POST",
        None,
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);

    let (status, _) = make_request(
        &client,
        &server.url("/subjects/not-a-subject!!!/sync-lift"),
        "POST",
        None,
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
}

#[test(tokio::test)]
async fn test_sink_deliveries_wiring() {
    // GET /sinks/deliveries wiring on a fresh node: empty view,
    // unknown sink 404s, malformed subject 400s. Delivery content
    // is covered by the core sink e2e.
    let Some((server, _dirs)) = TestServer::build(false, false, None).await
    else {
        return;
    };
    let client = Client::new();

    let (status, body) = make_request(
        &client,
        &server.url("/sinks/deliveries"),
        "GET",
        None,
        None,
    )
    .await;
    assert!(status.is_success(), "deliveries failed: {body}");
    assert_eq!(body, json!([]));

    let (status, _) = make_request(
        &client,
        &server.url("/sinks/deliveries?sink=no-such-sink"),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);

    let (status, _) = make_request(
        &client,
        &server.url("/sinks/deliveries?subject=!!!"),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
}

#[test]
fn test_actor_tree_and_deliveries_deserialization() {
    // Shape stability for the ops views: query filters default to
    // None, responses round-trip with every combination of
    // truncation, missing cursors and lag flags.
    let query: ActorTreeQuery = serde_json::from_value(json!({})).unwrap();
    assert_eq!(query.subject, None);
    assert_eq!(query.limit, None);
    let query: ActorTreeQuery =
        serde_json::from_value(json!({"subject": "s", "limit": 10})).unwrap();
    assert_eq!(query.subject.as_deref(), Some("s"));
    assert_eq!(query.limit, Some(10));

    let query: SinkDeliveriesQuery = serde_json::from_value(json!({})).unwrap();
    assert_eq!(query.subject, None);
    assert_eq!(query.sink, None);

    let tree = ActorTreeResponse {
        nodes: vec![
            ActorTreeNodeView {
                path: "/user/a".to_owned(),
                actor_type: "crate::A".to_owned(),
                depth: 0,
            },
            ActorTreeNodeView {
                path: "/user/a/b".to_owned(),
                actor_type: "crate::B".to_owned(),
                depth: 1,
            },
        ],
        total: 3,
        truncated: true,
    };
    let body: Value = serde_json::to_value(&tree).unwrap();
    assert_eq!(body.pointer("/nodes/1/depth"), Some(&json!(1)));
    assert_eq!(body.pointer("/truncated"), Some(&json!(true)));
    let back: ActorTreeResponse = serde_json::from_value(body).unwrap();
    assert_eq!(back.nodes.len(), 2);
    assert_eq!(back.total, 3);
    assert!(back.truncated);

    let row = SinkDeliveryState {
        sink: "s".to_owned(),
        subject_id: "sub".to_owned(),
        cursor_sn: None,
        last_seen_sn: 0,
        lagging: false,
    };
    let body: Value = serde_json::to_value(&row).unwrap();
    assert_eq!(body.pointer("/cursor_sn"), Some(&Value::Null));
    let back: SinkDeliveryState = serde_json::from_value(body).unwrap();
    assert_eq!(back.cursor_sn, None);
    assert!(!back.lagging);

    let row = SinkDeliveryState {
        sink: "s".to_owned(),
        subject_id: "sub".to_owned(),
        cursor_sn: Some(10),
        last_seen_sn: 10,
        lagging: false,
    };
    let back: SinkDeliveryState =
        serde_json::from_value(serde_json::to_value(&row).unwrap()).unwrap();
    assert_eq!(back.cursor_sn, Some(10));
}

#[test]
fn test_request_event_db_all_variants_deserialize() {
    // Every ledger event shape served by the query endpoints must
    // deserialize with its tag and map to its filter type: a new
    // variant or a renamed tag breaks clients silently otherwise.
    use ave_bridge::ave_common::bridge::request::EventRequestType;

    let cases: Vec<(Value, fn(&RequestEventDB))> = vec![
        (
            json!({
                "event": "create",
                "data": {
                    "name": "n",
                    "description": "d",
                    "schema_id": "S",
                    "namespace": "ns",
                },
            }),
            |event| {
                assert!(matches!(event, RequestEventDB::Create { .. }));
                assert!(matches!(
                    event.get_event_type(),
                    EventRequestType::Create
                ));
            },
        ),
        (
            json!({
                "event": "tracker_fact_full",
                "data": {
                    "payload": {"one": 0},
                    "viewpoints": [],
                    "evaluation_response": {"Patch": {"one": 0}},
                },
            }),
            |event| {
                assert!(matches!(
                    event,
                    RequestEventDB::TrackerFactFull { .. }
                ));
                assert!(matches!(
                    event.get_event_type(),
                    EventRequestType::Fact
                ));
            },
        ),
        (
            json!({
                "event": "tracker_fact_opaque",
                "data": {
                    "viewpoints": ["a"],
                    "evaluation_success": true,
                },
            }),
            |event| {
                assert!(matches!(
                    event,
                    RequestEventDB::TrackerFactOpaque { .. }
                ));
                assert!(matches!(
                    event.get_event_type(),
                    EventRequestType::Fact
                ));
            },
        ),
        (
            json!({
                "event": "governance_fact",
                "data": {
                    "payload": {},
                    "evaluation_response": {"Error": "boom"},
                    "approval_success": true,
                    "compilation_response": {
                        "Ok": {
                            "contracts": {},
                            "toolchain_version": "t",
                        },
                    },
                },
            }),
            |event| {
                assert!(matches!(event, RequestEventDB::GovernanceFact { .. }));
                assert!(matches!(
                    event.get_event_type(),
                    EventRequestType::Fact
                ));
            },
        ),
        (
            json!({
                "event": "transfer",
                "data": {
                    "evaluation_error": null,
                    "new_owner": "owner",
                },
            }),
            |event| {
                assert!(matches!(event, RequestEventDB::Transfer { .. }));
                assert!(matches!(
                    event.get_event_type(),
                    EventRequestType::Transfer
                ));
            },
        ),
        (json!({"event": "tracker_confirm"}), |event| {
            assert!(matches!(event, RequestEventDB::TrackerConfirm));
            assert!(matches!(
                event.get_event_type(),
                EventRequestType::Confirm
            ));
        }),
        (
            json!({
                "event": "governance_confirm",
                "data": {
                    "name_old_owner": null,
                    "evaluation_response": {"Error": "boom"},
                },
            }),
            |event| {
                assert!(matches!(
                    event,
                    RequestEventDB::GovernanceConfirm { .. }
                ));
                assert!(matches!(
                    event.get_event_type(),
                    EventRequestType::Confirm
                ));
            },
        ),
        (json!({"event": "reject"}), |event| {
            assert!(matches!(event, RequestEventDB::Reject));
            assert!(matches!(event.get_event_type(), EventRequestType::Reject));
        }),
        (json!({"event": "e_o_l"}), |event| {
            assert!(matches!(event, RequestEventDB::EOL));
            assert!(matches!(event.get_event_type(), EventRequestType::Eol));
        }),
    ];
    assert_eq!(cases.len(), 9);
    for (body, check) in cases {
        let event: RequestEventDB = serde_json::from_value(body).unwrap();
        check(&event);
        // Round-trip: what we serve parses back identically.
        let back: RequestEventDB =
            serde_json::from_value(serde_json::to_value(&event).unwrap())
                .unwrap();
        check(&back);
    }

    // Error verdicts keep their shape too.
    let eval: EvalResDB =
        serde_json::from_value(json!({"Error": "boom"})).unwrap();
    assert!(matches!(eval, EvalResDB::Error(_)));
    let comp: CompResDB = serde_json::from_value(json!({
        "Error": {"error": "boom", "toolchain_version": "t"},
    }))
    .unwrap();
    assert!(matches!(comp, CompResDB::Error { .. }));

    // Every request state round-trips (terminal or not).
    let states = vec![
        json!("InQueue"),
        json!("Handling"),
        json!({"Invalid": {
            "subject_id": "s",
            "who": "w",
            "sn": 1,
            "error": "e",
        }}),
        json!({"Abort": {
            "subject_id": "s",
            "who": "w",
            "sn": null,
            "error": "e",
        }}),
        json!("Reboot"),
        json!({"RebootDiff": {"seconds": 1, "count": 2}}),
        json!({"RebootTimeOut": {"seconds": 1, "count": 2}}),
        json!("Compilation"),
        json!("Evaluation"),
        json!("Approval"),
        json!("Validation"),
        json!("Distribution"),
        json!("Finish"),
    ];
    assert_eq!(states.len(), 13);
    for body in states {
        let state: RequestState = serde_json::from_value(body).unwrap();
        let back: RequestState =
            serde_json::from_value(serde_json::to_value(&state).unwrap())
                .unwrap();
        assert_eq!(
            serde_json::to_value(&state).unwrap(),
            serde_json::to_value(&back).unwrap()
        );
    }

    // Approval states keep their snake_case wire shape.
    for (body, expected) in [
        (json!("pending"), "pending"),
        (json!("accepted"), "accepted"),
        (json!("rejected"), "rejected"),
        (json!("obsolete"), "obsolete"),
    ] {
        let state: ApprovalState = serde_json::from_value(body).unwrap();
        assert_eq!(state.to_string(), expected);
    }
}
