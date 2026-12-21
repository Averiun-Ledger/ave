use std::time::Duration;

use ave_bridge::ave_common::identity::{KeyPair, keys::Ed25519Signer};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use test_log::test;

use crate::common::{
    MEMBER_PUBLIC_KEY, TestPersistencePaths, TestServer, TestServerOptions,
    add_example_schema_to_governance, add_governance_member_as_witness,
    create_governance, create_subject, login, make_request,
    server_auth_route_catalog, server_main_route_catalog,
    server_public_auth_route_catalog, wait_request_finish,
};

pub mod common;

fn safe_mode_main_route_classified(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("get", "/requests")
            | ("get", "/requests/{request_id}")
            | ("get", _)
            | ("post", "/requests")
            | ("post", "/subjects/{subject_id}/abort-request")
            | ("post", "/subjects/{subject_id}/update")
            | ("post", "/subjects/{subject_id}/manual-distribution")
            | ("post", "/subjects/{subject_id}/sync-lift")
            | ("put", "/governances/{subject_id}/authorize")
            | ("delete", "/governances/{subject_id}/authorize")
            | ("put", "/trackers/{subject_id}/ban")
            | ("delete", "/trackers/{subject_id}/ban")
            | ("put", "/subjects/{subject_id}/sync-peers")
            | ("delete", "/subjects/{subject_id}/sync-peers/{peer}")
            | ("delete", "/maintenance/subjects/{subject_id}")
            | ("patch", "/approvals/{subject_id}")
            | ("post", "/sinks/replay")
            | ("post", "/sinks/{sink_name}/unblock")
            | ("post", "/sinks/{sink_name}/test")
            | ("post", "/sinks/{sink_name}/reset-cursors")
    )
}

fn safe_mode_auth_route_classified(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("post", "/login")
            | ("get", _)
            | ("post", _)
            | ("put", _)
            | ("patch", _)
            | ("delete", _)
    )
}

#[derive(Debug)]
struct NodeFixture {
    governance_id: String,
    tracker_id: String,
    request_id: String,
}

#[derive(Debug)]
struct AuthFixture {
    user_id: i64,
    role_id: i64,
    api_key_id: String,
    usage_plan_id: String,
}

struct NodeEnv {
    server: TestServer,
    _dirs: Vec<tempfile::TempDir>,
    fixture: NodeFixture,
}

struct AuthEnv {
    server: TestServer,
    _dirs: Vec<tempfile::TempDir>,
    admin_api_key: String,
    fixture: AuthFixture,
}

async fn assert_safe_mode_blocked(
    client: &Client,
    server: &TestServer,
    api_key: Option<&str>,
    method: &str,
    path: &str,
    body: Option<Value>,
) {
    let (status, body) =
        make_request(client, &server.url(path), method, api_key, body).await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
    let error = body["error"]
        .as_str()
        .unwrap_or("missing error message")
        .to_ascii_lowercase();
    assert!(
        error.contains("safe mode"),
        "{path}: unexpected error body {body}"
    );
}

async fn wait_network_running(
    client: &Client,
    server: &TestServer,
    api_key: Option<&str>,
) {
    let mut last_status = StatusCode::INTERNAL_SERVER_ERROR;
    let mut last_body = Value::Null;
    for _ in 0..150 {
        let (status, body) = make_request(
            client,
            &server.url("/network-state"),
            "GET",
            api_key,
            None,
        )
        .await;
        let is_running = body
            .as_str()
            .is_some_and(|state| state.eq_ignore_ascii_case("running"));
        if status == StatusCode::OK && is_running {
            return;
        }
        last_status = status;
        last_body = body;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    panic!(
        "network did not reach running state in safe mode; last_status={last_status}, last_body={last_body}"
    );
}

async fn accept_approval(
    client: &Client,
    server: &TestServer,
    subject_id: &str,
) {
    for _ in 0..240 {
        let (status, body) = make_request(
            client,
            &server.url(&format!("/approvals/{subject_id}")),
            "GET",
            None,
            None,
        )
        .await;

        if status == StatusCode::OK && !body.is_null() {
            let (Some(request_id), Some(version), Some(issued_at)) = (
                body["request_id"].as_str(),
                body["version"].as_u64(),
                body["request"]["issued_at"]
                    .as_str()
                    .and_then(|s| s.parse::<u64>().ok()),
            ) else {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            };
            let (status, body) = make_request(
                client,
                &server.url(&format!("/approvals/{subject_id}")),
                "PATCH",
                None,
                Some(json!({
                    "state": "accepted",
                    "expected_request_id": request_id,
                    "expected_version": version,
                    "expected_issued_at": issued_at,
                })),
            )
            .await;
            if status == StatusCode::CONFLICT {
                continue;
            }
            assert_eq!(status, StatusCode::OK, "{body}");
            return;
        }

        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    panic!(
        "approval for subject {subject_id} did not become available in time"
    );
}

async fn setup_node_env_without_auth() -> Option<NodeEnv> {
    let normal_options = TestServerOptions {
        enable_auth: false,
        always_accept: false,
        node: None,
        safe_mode: false,
        node_type: "Bootstrap".to_string(),
        persistence: None,
        sinks_config: None,
        enable_doc: false,
    };
    let (server, dirs) = TestServer::build_with_options(normal_options).await?;

    let client = Client::new();
    let pending_member_public_key =
        KeyPair::Ed25519(Ed25519Signer::generate().ok()?)
            .public_key()
            .to_string();

    let governance_body = create_governance(&client, &server, None).await;
    let governance_id = governance_body["subject_id"].as_str()?.to_string();
    wait_request_finish(
        &client,
        &server,
        None,
        governance_body["request_id"].as_str()?,
    )
    .await;

    let schema_body = add_example_schema_to_governance(
        &client,
        &server,
        None,
        &governance_id,
        MEMBER_PUBLIC_KEY,
    )
    .await;
    accept_approval(&client, &server, &governance_id).await;
    wait_request_finish(
        &client,
        &server,
        None,
        schema_body["request_id"].as_str()?,
    )
    .await;

    let tracker_body = create_subject(
        &client,
        &server,
        None,
        &governance_id,
        "Example1",
        "Traceability Subject",
    )
    .await;
    let tracker_id = tracker_body["subject_id"].as_str()?.to_string();
    wait_request_finish(
        &client,
        &server,
        None,
        tracker_body["request_id"].as_str()?,
    )
    .await;

    let fact_body = add_governance_member_as_witness(
        &client,
        &server,
        None,
        &governance_id,
        &pending_member_public_key,
    )
    .await;
    let request_id = fact_body["request_id"].as_str()?.to_string();

    let (status, _) = make_request(
        &client,
        &server.url(&format!("/governances/{governance_id}/authorize")),
        "PUT",
        None,
        Some(json!([MEMBER_PUBLIC_KEY])),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let persistence = TestPersistencePaths::from_tempdirs(&dirs);
    server.shutdown().await;

    let safe_options = TestServerOptions {
        enable_auth: false,
        always_accept: false,
        node: Some((
            "12D3KooWHTVRgBSrQK3EmU1d2NoUgFUCLjF2pa4VZ1Qj14NdByEc".to_string(),
            65535,
        )),
        safe_mode: true,
        node_type: "Addressable".to_string(),
        persistence: Some(persistence),
        sinks_config: None,
        enable_doc: false,
    };
    let (safe_server, _) = TestServer::build_with_options(safe_options).await?;

    wait_network_running(&client, &safe_server, None).await;

    Some(NodeEnv {
        server: safe_server,
        _dirs: dirs,
        fixture: NodeFixture {
            governance_id,
            tracker_id,
            request_id,
        },
    })
}

async fn setup_auth_env_with_auth() -> Option<AuthEnv> {
    let normal_options = TestServerOptions {
        enable_auth: true,
        always_accept: true,
        node: None,
        safe_mode: false,
        node_type: "Bootstrap".to_string(),
        persistence: None,
        sinks_config: None,
        enable_doc: false,
    };
    let (server, dirs) = TestServer::build_with_options(normal_options).await?;

    let client = Client::new();
    let admin_api_key = login(&server, &client, "admin", "AdminPass123!")
        .await
        .ok()?;

    let (status, body) = make_request(
        &client,
        &server.url("/admin/users"),
        "POST",
        Some(&admin_api_key),
        Some(json!({
            "username": "safe_mode_user",
            "password": "SafeUser123!",
            "must_change_password": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let user_id = body["id"].as_i64()?;

    let (status, body) = make_request(
        &client,
        &server.url("/admin/roles"),
        "POST",
        Some(&admin_api_key),
        Some(json!({
            "name": "safe_mode_role",
            "description": "safe mode role"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let role_id = body["id"].as_i64()?;

    let (status, _) = make_request(
        &client,
        &server.url(&format!("/admin/users/{user_id}/roles/{role_id}")),
        "POST",
        Some(&admin_api_key),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = make_request(
        &client,
        &server.url(&format!("/admin/roles/{role_id}/permissions")),
        "POST",
        Some(&admin_api_key),
        Some(json!({
            "resource": "node_request",
            "action": "get",
            "allowed": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = make_request(
        &client,
        &server.url(&format!("/admin/users/{user_id}/permissions")),
        "POST",
        Some(&admin_api_key),
        Some(json!({
            "resource": "node_subject",
            "action": "get",
            "allowed": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let usage_plan_id = "safe-mode-plan";
    let (status, _) = make_request(
        &client,
        &server.url("/admin/usage-plans"),
        "POST",
        Some(&admin_api_key),
        Some(json!({
            "id": usage_plan_id,
            "name": "Safe Mode Plan",
            "description": "plan for safe mode tests",
            "monthly_events": 1000
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = make_request(
        &client,
        &server.url("/me/api-keys"),
        "POST",
        Some(&admin_api_key),
        Some(json!({
            "name": "safe-mode-service-key",
            "description": "service key",
            "expires_in_seconds": 3600
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let api_key_id = body["key_info"]["id"].as_str()?.to_string();

    let (status, _) = make_request(
        &client,
        &server.url(&format!("/admin/api-keys/user/{user_id}")),
        "POST",
        Some(&admin_api_key),
        Some(json!({
            "name": "safe-mode-user-key",
            "description": "user key",
            "expires_in_seconds": 3600
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = make_request(
        &client,
        &server.url(&format!("/admin/api-keys/{api_key_id}/plan")),
        "PUT",
        Some(&admin_api_key),
        Some(json!({
            "plan_id": usage_plan_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let persistence = TestPersistencePaths::from_tempdirs(&dirs);
    server.shutdown().await;

    let safe_options = TestServerOptions {
        enable_auth: true,
        always_accept: true,
        node: Some((
            "12D3KooWHTVRgBSrQK3EmU1d2NoUgFUCLjF2pa4VZ1Qj14NdByEc".to_string(),
            65535,
        )),
        safe_mode: true,
        node_type: "Addressable".to_string(),
        persistence: Some(persistence),
        sinks_config: None,
        enable_doc: false,
    };
    let (safe_server, _) = TestServer::build_with_options(safe_options).await?;

    let safe_admin_api_key =
        login(&safe_server, &client, "admin", "AdminPass123!")
            .await
            .ok()?;

    wait_network_running(&client, &safe_server, Some(&safe_admin_api_key))
        .await;

    Some(AuthEnv {
        server: safe_server,
        _dirs: dirs,
        admin_api_key: safe_admin_api_key,
        fixture: AuthFixture {
            user_id,
            role_id,
            api_key_id,
            usage_plan_id: usage_plan_id.to_string(),
        },
    })
}

#[test(tokio::test)]
async fn safe_mode_node_api_without_auth_keeps_reads_and_blocks_mutations() {
    let Some(env) = setup_node_env_without_auth().await else {
        return;
    };
    let client = Client::new();
    let fixture = &env.fixture;

    let query_paths = [
        "/config".to_string(),
        format!("/subjects/{}/events", fixture.governance_id),
        format!("/subjects/{}/events", fixture.tracker_id),
        format!("/subjects/{}/events/0", fixture.governance_id),
        format!("/subjects/{}/events/0", fixture.tracker_id),
        format!("/subjects/{}/aborts", fixture.governance_id),
        format!(
            "/subjects/{}/events-first-last?quantity=1",
            fixture.governance_id
        ),
    ];

    for path in query_paths {
        let (status, body) =
            make_request(&client, &env.server.url(&path), "GET", None, None)
                .await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }

    let (status, body) = make_request(
        &client,
        &env.server.url("/public-key"),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let public_key = body.as_str().unwrap_or_default();
    assert!(!public_key.is_empty());

    let (status, body) =
        make_request(&client, &env.server.url("/peer-id"), "GET", None, None)
            .await;
    assert_eq!(status, StatusCode::OK);
    let peer_id = body.as_str().unwrap_or_default();
    assert!(!peer_id.is_empty());

    let (status, body) = make_request(
        &client,
        &env.server.url("/network-state"),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!("Running"));

    let (status, body) = make_request(
        &client,
        &env.server.url("/requests-in-manager"),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["handling"][fixture.governance_id.as_str()],
        json!(fixture.request_id)
    );
    assert_eq!(body["in_queue"], json!({}));

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/requests-in-manager/{}", fixture.governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["handling"], json!(fixture.request_id));
    assert!(body["in_queue"].is_null(), "{body}");

    let (status, body) = make_request(
        &client,
        &env.server.url("/pending-transfers"),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!([]));

    let (status, body) = make_request(
        &client,
        &env.server.url("/governances/authorized"),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let authorized_govs = body.as_array().cloned().unwrap_or_default();
    assert_eq!(authorized_govs, vec![json!(fixture.governance_id)]);

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/subjects/{}/sync-peers", fixture.governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let witnesses = body.as_array().cloned().unwrap_or_default();
    assert_eq!(witnesses, vec![json!(MEMBER_PUBLIC_KEY)]);

    let (status, body) = make_request(
        &client,
        &env.server.url("/governances"),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let govs = body.as_array().cloned().unwrap_or_default();
    assert_eq!(govs.len(), 1, "{body}");
    assert_eq!(govs[0]["governance_id"], json!(fixture.governance_id));
    assert_eq!(govs[0]["name"], json!("Governance"));
    assert_eq!(govs[0]["active"], json!(true));

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/governances/{}/subjects", fixture.governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let subjects = body.as_array().cloned().unwrap_or_default();
    assert_eq!(subjects.len(), 1, "{body}");
    assert_eq!(subjects[0]["subject_id"], json!(fixture.tracker_id));
    assert_eq!(subjects[0]["schema_id"], json!("Example1"));

    let (status, body) = make_request(
        &client,
        &env.server.url(&format!(
            "/governances/{}/subjects?schema_id=Example1",
            fixture.governance_id
        )),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let subjects = body.as_array().cloned().unwrap_or_default();
    assert_eq!(subjects.len(), 1, "{body}");
    assert_eq!(subjects[0]["subject_id"], json!(fixture.tracker_id));

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/approvals/{}", fixture.governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], json!("pending"));
    assert_eq!(body["request"]["subject_id"], json!(fixture.governance_id));

    let (status, body) =
        make_request(&client, &env.server.url("/approvals"), "GET", None, None)
            .await;
    assert_eq!(status, StatusCode::OK);
    let approvals = body.as_array().cloned().unwrap_or_default();
    assert_eq!(approvals.len(), 1, "{body}");
    assert_eq!(approvals[0]["state"], json!("pending"));

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/subjects/{}/state", fixture.governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["subject_id"], json!(fixture.governance_id));
    assert_eq!(body["schema_id"], json!("governance"));

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/subjects/{}/state", fixture.tracker_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["subject_id"], json!(fixture.tracker_id));
    assert_eq!(body["governance_id"], json!(fixture.governance_id));

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/subjects/{}/sink-events", fixture.governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["events"].is_array(), "{body}");

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/subjects/{}/sink-events", fixture.tracker_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["events"].is_array(), "{body}");

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/maintenance/subjects/{}", fixture.tracker_id)),
        "DELETE",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let message = body.as_str().unwrap_or_default().to_ascii_lowercase();
    assert!(message.contains("tracker deleted successfully"), "{body}");

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/subjects/{}/state", fixture.tracker_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/governances/{}/subjects", fixture.governance_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let subjects = body.as_array().cloned().unwrap_or_default();
    assert!(subjects.is_empty(), "{body}");

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/maintenance/subjects/{}", fixture.tracker_id)),
        "DELETE",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/maintenance/subjects/{}", fixture.governance_id)),
        "DELETE",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.as_str()
            .unwrap_or_default()
            .contains("Governance deleted successfully")
    );

    let (status, body) = make_request(
        &client,
        &env.server
            .url(&format!("/maintenance/subjects/{}", fixture.governance_id)),
        "DELETE",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("not found")
    );

    let (status, body) =
        make_request(&client, &env.server.url("/config"), "GET", None, None)
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["node"]["safe_mode"], json!(true));
    assert_eq!(body["node"]["network"]["node_type"], json!("Addressable"));

    let (status, body) =
        make_request(&client, &env.server.url("/requests"), "GET", None, None)
            .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("request tracking is unavailable")
    );

    let (status, body) = make_request(
        &client,
        &env.server.url(&format!("/requests/{}", fixture.request_id)),
        "GET",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("request tracking is unavailable")
    );

    let metrics_response = client
        .get(env.server.url("/metrics"))
        .send()
        .await
        .expect("metrics request");
    assert_eq!(metrics_response.status(), StatusCode::OK);

    assert_safe_mode_blocked(
        &client,
        &env.server,
        None,
        "POST",
        "/requests",
        Some(json!({
            "request": {
                "event": "create",
                "data": {
                    "name": "Blocked Governance",
                    "description": "Should fail in safe mode",
                    "schema_id": "governance"
                }
            }
        })),
    )
    .await;
    assert_safe_mode_blocked(
        &client,
        &env.server,
        None,
        "PATCH",
        &format!("/approvals/{}", fixture.governance_id),
        Some(json!({
            "state": "accepted",
            "expected_request_id": "blocked",
            "expected_version": 0,
            "expected_issued_at": 0,
        })),
    )
    .await;
    assert_safe_mode_blocked(
        &client,
        &env.server,
        None,
        "POST",
        &format!("/subjects/{}/abort-request", fixture.governance_id),
        None,
    )
    .await;
    assert_safe_mode_blocked(
        &client,
        &env.server,
        None,
        "PUT",
        &format!("/governances/{}/authorize", fixture.governance_id),
        Some(json!([MEMBER_PUBLIC_KEY])),
    )
    .await;
    assert_safe_mode_blocked(
        &client,
        &env.server,
        None,
        "DELETE",
        &format!("/governances/{}/authorize", fixture.governance_id),
        None,
    )
    .await;
    assert_safe_mode_blocked(
        &client,
        &env.server,
        None,
        "POST",
        &format!("/subjects/{}/update", fixture.governance_id),
        None,
    )
    .await;
    assert_safe_mode_blocked(
        &client,
        &env.server,
        None,
        "POST",
        &format!("/subjects/{}/manual-distribution", fixture.governance_id),
        None,
    )
    .await;
    assert_safe_mode_blocked(
        &client,
        &env.server,
        None,
        "POST",
        &format!("/subjects/{}/sync-lift", fixture.governance_id),
        None,
    )
    .await;
}

#[test(tokio::test)]
async fn safe_mode_auth_api_with_auth_keeps_reads_and_blocks_mutations() {
    let Some(env) = setup_auth_env_with_auth().await else {
        return;
    };
    let client = Client::new();
    let api_key = env.admin_api_key.as_str();
    let fixture = &env.fixture;

    let read_paths = [
        "/admin/users".to_string(),
        format!("/admin/users/{}", fixture.user_id),
        format!("/admin/users/{}/permissions", fixture.user_id),
        "/admin/roles".to_string(),
        format!("/admin/roles/{}", fixture.role_id),
        format!("/admin/roles/{}/permissions", fixture.role_id),
        format!("/admin/api-keys/user/{}", fixture.user_id),
        "/admin/api-keys".to_string(),
        format!("/admin/api-keys/{}", fixture.api_key_id),
        format!("/admin/api-keys/{}/quota", fixture.api_key_id),
        "/admin/usage-plans".to_string(),
        format!("/admin/usage-plans/{}", fixture.usage_plan_id),
        "/admin/resources".to_string(),
        "/admin/actions".to_string(),
        "/admin/audit-logs".to_string(),
        "/admin/audit-logs/stats".to_string(),
        "/admin/rate-limits/stats".to_string(),
        "/admin/config".to_string(),
        "/me".to_string(),
        "/me/permissions".to_string(),
        "/me/permissions/detailed".to_string(),
        "/me/api-keys".to_string(),
    ];

    for path in read_paths {
        let (status, body) = make_request(
            &client,
            &env.server.url(&path),
            "GET",
            Some(api_key),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }

    let (status, body) = make_request(
        &client,
        &env.server.url("/login"),
        "POST",
        None,
        Some(json!({
            "username": "admin",
            "password": "AdminPass123!"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["api_key"].as_str().is_some());

    let blocked = [
        (
            None,
            "POST",
            "/change-password".to_string(),
            Some(json!({
                "username": "admin",
                "current_password": "AdminPass123!",
                "new_password": "AnotherPass123!"
            })),
        ),
        (
            Some(api_key),
            "POST",
            "/admin/users".to_string(),
            Some(json!({
                "username": "blocked_user",
                "password": "Blocked123!",
                "must_change_password": false
            })),
        ),
        (
            Some(api_key),
            "PUT",
            format!("/admin/users/{}", fixture.user_id),
            Some(json!({"is_active": false})),
        ),
        (
            Some(api_key),
            "DELETE",
            format!("/admin/users/{}", fixture.user_id),
            None,
        ),
        (
            Some(api_key),
            "POST",
            format!("/admin/users/{}/password", fixture.user_id),
            Some(json!({"password": "BlockedReset123!"})),
        ),
        (
            Some(api_key),
            "POST",
            format!(
                "/admin/users/{}/roles/{}",
                fixture.user_id, fixture.role_id
            ),
            None,
        ),
        (
            Some(api_key),
            "DELETE",
            format!(
                "/admin/users/{}/roles/{}",
                fixture.user_id, fixture.role_id
            ),
            None,
        ),
        (
            Some(api_key),
            "POST",
            format!("/admin/users/{}/permissions", fixture.user_id),
            Some(json!({
                "resource": "node_subject",
                "action": "delete",
                "allowed": false
            })),
        ),
        (
            Some(api_key),
            "DELETE",
            format!(
                "/admin/users/{}/permissions?resource=node_subject&action=get",
                fixture.user_id
            ),
            None,
        ),
        (
            Some(api_key),
            "POST",
            "/admin/roles".to_string(),
            Some(json!({"name": "blocked_role", "description": "blocked"})),
        ),
        (
            Some(api_key),
            "PUT",
            format!("/admin/roles/{}", fixture.role_id),
            Some(json!({"description": "blocked update"})),
        ),
        (
            Some(api_key),
            "DELETE",
            format!("/admin/roles/{}", fixture.role_id),
            None,
        ),
        (
            Some(api_key),
            "POST",
            format!("/admin/roles/{}/permissions", fixture.role_id),
            Some(json!({
                "resource": "node_request",
                "action": "post",
                "allowed": true
            })),
        ),
        (
            Some(api_key),
            "DELETE",
            format!(
                "/admin/roles/{}/permissions?resource=node_request&action=get",
                fixture.role_id
            ),
            None,
        ),
        (
            Some(api_key),
            "POST",
            format!("/admin/api-keys/user/{}", fixture.user_id),
            Some(json!({
                "name": "blocked-key",
                "description": "blocked",
                "expires_in_seconds": 3600
            })),
        ),
        (
            Some(api_key),
            "DELETE",
            format!("/admin/api-keys/{}?reason=blocked", fixture.api_key_id),
            None,
        ),
        (
            Some(api_key),
            "POST",
            format!("/admin/api-keys/{}/rotate", fixture.api_key_id),
            Some(json!({
                "name": "rotated",
                "description": "blocked rotate",
                "expires_in_seconds": 3600,
                "reason": "blocked"
            })),
        ),
        (
            Some(api_key),
            "PUT",
            format!("/admin/api-keys/{}/plan", fixture.api_key_id),
            Some(json!({"plan_id": fixture.usage_plan_id})),
        ),
        (
            Some(api_key),
            "POST",
            format!("/admin/api-keys/{}/quota-extensions", fixture.api_key_id),
            Some(json!({"extra_events": 100, "reason": "blocked"})),
        ),
        (
            Some(api_key),
            "POST",
            "/admin/usage-plans".to_string(),
            Some(json!({
                "id": "blocked-plan",
                "name": "blocked plan",
                "description": "blocked",
                "monthly_events": 100
            })),
        ),
        (
            Some(api_key),
            "PUT",
            format!("/admin/usage-plans/{}", fixture.usage_plan_id),
            Some(json!({"description": "blocked update"})),
        ),
        (
            Some(api_key),
            "DELETE",
            format!("/admin/usage-plans/{}", fixture.usage_plan_id),
            None,
        ),
        (
            Some(api_key),
            "PUT",
            "/admin/config/auth.rate_limit.max_requests".to_string(),
            Some(json!({"value": 9999})),
        ),
        (
            Some(api_key),
            "POST",
            "/me/api-keys".to_string(),
            Some(json!({
                "name": "another-key",
                "description": "blocked",
                "expires_in_seconds": 3600
            })),
        ),
        (
            Some(api_key),
            "DELETE",
            format!("/me/api-keys/{}", fixture.api_key_id),
            None,
        ),
    ];

    for (key, method, path, body) in blocked {
        assert_safe_mode_blocked(
            &client,
            &env.server,
            key,
            method,
            &path,
            body,
        )
        .await;
    }
}

#[test]
fn safe_mode_tests_cover_all_http_route_catalogs() {
    let catalog_main = server_main_route_catalog();
    let unclassified_main: Vec<_> = catalog_main
        .into_iter()
        .filter(|(method, path)| !safe_mode_main_route_classified(method, path))
        .collect();
    assert!(
        unclassified_main.is_empty(),
        "Safe mode main routes without policy classification: {unclassified_main:?}"
    );

    let mut catalog_auth = server_auth_route_catalog();
    catalog_auth.extend(server_public_auth_route_catalog());
    let unclassified_auth: Vec<_> = catalog_auth
        .into_iter()
        .filter(|(method, path)| !safe_mode_auth_route_classified(method, path))
        .collect();
    assert!(
        unclassified_auth.is_empty(),
        "Safe mode auth routes without policy classification: {unclassified_auth:?}"
    );
}
