// Ave HTTP Auth System - Database Integration Tests
//
// Comprehensive tests for user management, roles, API keys, and permissions

pub mod common;
use common::TestDbExt;

use std::sync::{Arc, Barrier};

use ave_bridge::auth::RateLimitConfig;
use ave_http::auth::database::DatabaseError;
use ave_http::auth::models::*;
use test_log::test;

use crate::common::create_test_db;

use ave_bridge::auth::{
    ApiKeyConfig, AuthConfig, EndpointRateLimit, LockoutConfig, SessionConfig,
};
use ave_http::auth::{RotateApiKeyParams, database::AuthDatabase};
use std::collections::BTreeSet;
use tempfile::TempDir;

#[test]
fn database_tests_route_inputs_exist_in_http_catalog() {
    let mut catalog = common::server_main_route_catalog();
    catalog.extend(common::server_auth_route_catalog());
    catalog.extend(common::server_public_auth_route_catalog());

    let expected: BTreeSet<(String, String)> = [
        ("get".to_string(), "/peer-id".to_string()),
        ("post".to_string(), "/login".to_string()),
        ("post".to_string(), "/change-password".to_string()),
    ]
    .into_iter()
    .collect();

    let missing: Vec<_> = expected.difference(&catalog).cloned().collect();
    assert!(
        missing.is_empty(),
        "Database tests reference routes that do not exist in server.rs: {missing:?}"
    );
}

async fn create_test_db_with_rate_limit(
    rate_limit: RateLimitConfig,
) -> (AuthDatabase, TempDir) {
    let dir = tempfile::tempdir().expect("Can not create temporal directory");
    let path = dir.path().to_path_buf();

    let config = AuthConfig {
        durability: false,
        enable: true,
        database_path: path,
        superadmin: "admin".to_string(),
        api_key: ApiKeyConfig {
            default_ttl_seconds: 0,
            max_keys_per_user: 10,
            prefix: "ave_node_".to_string(),
        },
        lockout: LockoutConfig {
            max_attempts: 5,
            duration_seconds: 900,
        },
        rate_limit,
        session: SessionConfig {
            audit_enable: true,
            audit_retention_days: 90,
            audit_max_entries: 1_000_000,
        },
    };

    (
        AuthDatabase::new(config, "AdminPass123!", None).unwrap(),
        dir,
    )
}

// =============================================================================
// USER MANAGEMENT TESTS
// =============================================================================

#[test(tokio::test)]
async fn test_create_user_success() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    assert_eq!(user.username, "testuser");
    assert!(user.is_active);
    assert_eq!(user.failed_login_attempts, 0);
}

#[test(tokio::test)]
async fn test_create_user_duplicate() {
    let (db, _dirs) = create_test_db();

    db.create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let result =
        db.create_user("testuser", "TestPass123!", None, None, Some(false));

    assert!(matches!(result, Err(DatabaseError::Duplicate(_))));
}

#[test(tokio::test)]
async fn test_get_user_by_id() {
    let (db, _dirs) = create_test_db();

    let created = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let fetched = db.get_user_by_id(created.id).unwrap();

    assert_eq!(fetched.username, "testuser");
    assert_eq!(fetched.id, created.id);
}

#[test(tokio::test)]
async fn test_update_user() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    // Update password
    db.update_user(user.id, Some("NewPass456!"), None).unwrap();

    // Verify new password works
    let result = db.verify_credentials("testuser", "NewPass456!");
    assert!(result.is_ok());
}

#[test(tokio::test)]
async fn test_deactivate_user() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    // Deactivate
    db.update_user(user.id, None, Some(false)).unwrap();

    // Should not be able to login
    let result = db.verify_credentials("testuser", "TestPass123!");
    assert!(matches!(result, Err(DatabaseError::PermissionDenied(_))));
}

#[test(tokio::test)]
async fn test_list_users() {
    let (db, _dirs) = create_test_db();

    db.create_user("user1", "TestPass123!", None, None, Some(false))
        .unwrap();
    db.create_user("user2", "TestPass123!", None, None, Some(false))
        .unwrap();

    let users = db.list_users(false, 100, 0).unwrap();

    // At least 3 users (admin + user1 + user2)
    assert!(users.len() >= 3);
}

#[test(tokio::test)]
async fn test_list_users_pagination() {
    let (db, _dirs) = create_test_db();

    // Create 5 test users
    for i in 1..=5 {
        db.create_user(
            &format!("user{}", i),
            "TestPass123!",
            None,
            None,
            Some(false),
        )
        .unwrap();
    }

    // Test limit
    let page1 = db.list_users(false, 2, 0).unwrap();
    assert_eq!(page1.len(), 2, "First page should have 2 users");

    // Test offset
    let page2 = db.list_users(false, 2, 2).unwrap();
    assert_eq!(page2.len(), 2, "Second page should have 2 users");

    // Verify different users on different pages
    assert_ne!(
        page1[0].username, page2[0].username,
        "Pages should have different users"
    );

    // Test getting all users
    let all_users = db.list_users(false, 100, 0).unwrap();
    assert!(
        all_users.len() >= 6,
        "Should have at least 6 users (admin + 5 created)"
    );

    // Test offset beyond available users
    let beyond = db.list_users(false, 10, 100).unwrap();
    assert_eq!(beyond.len(), 0, "Offset beyond users should return empty");

    // Test limit of 1
    let single = db.list_users(false, 1, 0).unwrap();
    assert_eq!(single.len(), 1, "Limit 1 should return exactly 1 user");
}

#[test(tokio::test)]
async fn test_delete_user() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    db.delete_user(user.id).unwrap();

    // Should not be able to get deleted user
    let result = db.get_user_by_id(user.id);
    assert!(matches!(result, Err(DatabaseError::NotFound(_))));
}

#[test(tokio::test)]
async fn test_recreate_username_after_soft_delete() {
    let (db, _dirs) = create_test_db();

    let deleted_user = db
        .create_user("reusable_user", "TestPass123!", None, None, Some(false))
        .unwrap();

    db.delete_user(deleted_user.id).unwrap();

    let recreated_user = db
        .create_user("reusable_user", "TestPass123!", None, None, Some(false))
        .unwrap();

    assert_ne!(recreated_user.id, deleted_user.id);
    assert_eq!(recreated_user.username, "reusable_user");
    assert!(matches!(
        db.get_user_by_id(deleted_user.id),
        Err(DatabaseError::NotFound(_))
    ));
}

// =============================================================================
// AUTHENTICATION TESTS
// =============================================================================

#[test(tokio::test)]
async fn test_verify_credentials_success() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    // Force password change requirement
    db.admin_reset_password(user.id, "NewPass456!").unwrap();

    // Change password with different value
    db.change_password_with_credentials(
        "testuser",
        "NewPass456!",
        "FinalPass789!",
    )
    .unwrap();

    let user = db.verify_credentials("testuser", "FinalPass789!").unwrap();
    assert_eq!(user.username, "testuser");
}

#[test(tokio::test)]
async fn test_verify_credentials_wrong_password() {
    let (db, _dirs) = create_test_db();

    db.create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    let result = db.verify_credentials("testuser", "WrongPassword");
    assert!(matches!(result, Err(DatabaseError::PermissionDenied(_))));
}

#[test(tokio::test)]
async fn test_account_lockout_after_failed_attempts() {
    let (db, _dirs) = create_test_db();

    db.create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    // 5 failed attempts (lockout threshold)
    for _ in 0..5 {
        let _ = db.verify_credentials("testuser", "WrongPassword");
    }

    // Even correct password should fail now (generic error to avoid enumeration)
    let result = db.verify_credentials("testuser", "TestPass123!");
    assert!(matches!(result, Err(DatabaseError::PermissionDenied(_))));
}

#[test(tokio::test)]
async fn test_failed_attempts_reset_on_success() {
    let (db, _dirs) = create_test_db();

    db.create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    // 2 failed attempts
    let _ = db.verify_credentials("testuser", "Wrong1");
    let _ = db.verify_credentials("testuser", "Wrong2");

    // Successful login resets counter
    db.verify_credentials("testuser", "TestPass123!").unwrap();

    // Can fail 5 more times before lockout
    for _ in 0..4 {
        let _ = db.verify_credentials("testuser", "Wrong");
    }

    // Should still work
    let result = db.verify_credentials("testuser", "TestPass123!");
    assert!(result.is_ok());
}

// =============================================================================
// ROLE MANAGEMENT TESTS
// =============================================================================

#[test(tokio::test)]
async fn test_create_role() {
    let (db, _dirs) = create_test_db();

    let role = db.create_role("editor", Some("Editor role")).unwrap();

    assert_eq!(role.name.unwrap(), "editor");
    assert_eq!(role.description, Some("Editor role".to_string()));
}

#[test(tokio::test)]
async fn test_create_role_duplicate() {
    let (db, _dirs) = create_test_db();

    db.create_role("editor", None).unwrap();
    let result = db.create_role("editor", None);

    assert!(matches!(result, Err(DatabaseError::Duplicate(_))));
}

#[test(tokio::test)]
async fn test_assign_role_to_user() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let role = db.create_role("editor", None).unwrap();

    db.assign_role_to_user(user.id, role.id, None).unwrap();

    let roles = db.get_user_roles(user.id).unwrap();
    assert!(roles.contains(&"editor".to_string()));

    // The batched list_users path must carry the same roles.
    let listed = db.list_users(true, 100, 0).unwrap();
    let listed_user = listed
        .iter()
        .find(|u| u.id == user.id)
        .expect("user listed");
    assert!(listed_user.roles.contains(&"editor".to_string()));
}

#[test(tokio::test)]
async fn test_remove_role_from_user() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let role = db.create_role("editor", None).unwrap();

    db.assign_role_to_user(user.id, role.id, None).unwrap();
    db.remove_role_from_user(user.id, role.id).unwrap();

    let roles = db.get_user_roles(user.id).unwrap();
    assert!(!roles.contains(&"editor".to_string()));
}

#[test(tokio::test)]
async fn test_user_with_multiple_roles() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let role1 = db.create_role("editor", None).unwrap();
    let role2 = db.create_role("viewer", None).unwrap();

    db.assign_role_to_user(user.id, role1.id, None).unwrap();
    db.assign_role_to_user(user.id, role2.id, None).unwrap();

    let roles = db.get_user_roles(user.id).unwrap();
    assert!(roles.contains(&"editor".to_string()));
    assert!(roles.contains(&"viewer".to_string()));
}

#[test(tokio::test)]
async fn test_delete_role() {
    let (db, _dirs) = create_test_db();

    let role = db.create_role("temp_role", None).unwrap();

    db.delete_role(role.id).unwrap();

    let result = db.get_role_by_name("temp_role");
    assert!(matches!(result, Err(DatabaseError::NotFound(_))));
}

// =============================================================================
// API KEY TESTS
// =============================================================================

#[test(tokio::test)]
async fn test_create_api_key() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    let (api_key, key_info) = db
        .create_api_key(user.id, Some("test_key"), None, None, false)
        .unwrap();

    assert!(!api_key.is_empty());
    assert_eq!(key_info.name, "test_key".to_string());
    assert!(!key_info.revoked);
}

#[test(tokio::test)]
async fn test_management_key_does_not_count_toward_service_key_limit() {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut config = AuthConfig::default();
    config.enable = true;
    config.database_path = tmp_dir.path().to_path_buf();
    config.api_key.default_ttl_seconds = 0;
    config.api_key.max_keys_per_user = 1;
    let db = AuthDatabase::new(config, "AdminPass123!", None).unwrap();

    let user = db
        .create_user("limit_test_user", "TestPass123!", None, None, Some(false))
        .unwrap();

    let (_management_key, management_info) = db
        .create_api_key(user.id, Some("limit_test_session"), None, None, true)
        .unwrap();
    assert!(management_info.is_management);

    let service_key =
        db.create_api_key(user.id, Some("service_key_1"), None, None, false);
    assert!(
        service_key.is_ok(),
        "service key quota should ignore active management keys"
    );
}

#[test(tokio::test)]
async fn test_verify_api_key_success() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (api_key, _) = db
        .create_api_key(user.id, Some("key_verify"), None, None, false)
        .unwrap();

    let context = db
        .authenticate_api_key_request(&api_key, None, "/peer-id")
        .unwrap();

    assert_eq!(context.username, "testuser");
    assert_eq!(context.user_id, user.id);
}

#[test(tokio::test)]
async fn test_verify_api_key_invalid() {
    let (db, _dirs) = create_test_db();

    let result =
        db.authenticate_api_key_request("invalid_key_12345", None, "/peer-id");

    assert!(matches!(result, Err(DatabaseError::PermissionDenied(_))));
}

#[test(tokio::test)]
async fn test_api_key_expiration() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    // Create key with 1 second TTL
    let (api_key, _) = db
        .create_api_key(user.id, Some("ttl1"), None, Some(1), false)
        .unwrap();

    // Should work immediately
    assert!(
        db.authenticate_api_key_request(&api_key, None, "/peer-id")
            .is_ok()
    );

    // Poll until expiry instead of assuming a fixed sleep is enough.
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let result =
            db.authenticate_api_key_request(&api_key, None, "/peer-id");
        if matches!(result, Err(DatabaseError::PermissionDenied(_))) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "api key did not expire in time; last result: {result:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[test(tokio::test)]
async fn test_api_key_ttl_uses_system_default_when_absent_or_zero() {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut config = AuthConfig::default();
    config.enable = true;
    config.database_path = tmp_dir.path().to_path_buf();
    config.api_key.default_ttl_seconds = 100;
    let db = AuthDatabase::new(config, "AdminPass123!", None).unwrap();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    // No TTL provided -> should use system default
    let (_, info1) = db
        .create_api_key(user.id, Some("default1"), None, None, false)
        .unwrap();
    assert_eq!(info1.expires_at, Some(info1.created_at + 100));

    // TTL = 0 provided -> should NEVER expire (explicit permanent key)
    let (_, info2) = db
        .create_api_key(user.id, Some("default2"), None, Some(0), false)
        .unwrap();
    assert_eq!(
        info2.expires_at, None,
        "TTL=0 should create permanent key (never expires)"
    );
}

#[test(tokio::test)]
async fn test_api_key_ttl_honors_explicit_value_and_uses_system_default_when_absent()
 {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut config = AuthConfig::default();
    config.enable = true;
    config.database_path = tmp_dir.path().to_path_buf();
    config.api_key.default_ttl_seconds = 50;
    let db = AuthDatabase::new(config, "AdminPass123!", None).unwrap();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    let (_, explicit) = db
        .create_api_key(user.id, Some("capped"), None, Some(100), false)
        .unwrap();
    assert_eq!(explicit.expires_at, Some(explicit.created_at + 100));

    // When no explicit TTL is provided, system TTL is used as default
    let (_, defaulted) = db
        .create_api_key(user.id, Some("defaulted"), None, None, false)
        .unwrap();
    assert_eq!(defaulted.expires_at, Some(defaulted.created_at + 50));

    // When system TTL is 0, explicit user TTL is still honored
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut config = AuthConfig::default();
    config.enable = true;
    config.database_path = tmp_dir.path().to_path_buf();
    config.api_key.default_ttl_seconds = 0;
    let db = AuthDatabase::new(config, "AdminPass123!", None).unwrap();

    let user = db
        .create_user("testuser2", "TestPass123!", None, None, Some(false))
        .unwrap();

    let (_, info) = db
        .create_api_key(user.id, Some("capped2"), None, Some(30), false)
        .unwrap();
    assert_eq!(info.expires_at, Some(info.created_at + 30));
}

#[test(tokio::test)]
async fn test_update_system_config_applies_api_key_ttl_immediately() {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut config = AuthConfig::default();
    config.enable = true;
    config.database_path = tmp_dir.path().to_path_buf();
    config.api_key.default_ttl_seconds = 0;
    let db = AuthDatabase::new(config, "AdminPass123!", None).unwrap();

    let user = db
        .create_user("hotttl", "TestPass123!", None, None, Some(false))
        .unwrap();

    db.update_system_config("api_key_default_ttl_seconds", "45", Some(1))
        .unwrap();

    let (_, info) = db
        .create_api_key(user.id, Some("runtime-ttl"), None, None, false)
        .unwrap();
    assert_eq!(info.expires_at, Some(info.created_at + 45));
}

#[test(tokio::test)]
async fn test_update_system_config_does_not_backfill_existing_api_keys() {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut config = AuthConfig::default();
    config.enable = true;
    config.database_path = tmp_dir.path().to_path_buf();
    config.api_key.default_ttl_seconds = 0;
    let db = AuthDatabase::new(config, "AdminPass123!", None).unwrap();

    let user = db
        .create_user("legacyttl", "TestPass123!", None, None, Some(false))
        .unwrap();

    let (api_key, info) = db
        .create_api_key(user.id, Some("legacy-runtime-ttl"), None, None, false)
        .unwrap();
    assert_eq!(info.expires_at, None);

    db.update_system_config("api_key_default_ttl_seconds", "1", Some(1))
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let deleted = db.cleanup_expired_api_keys().unwrap();
    assert_eq!(deleted, 0);
    assert!(
        db.authenticate_api_key_request(&api_key, None, "/peer-id")
            .is_ok()
    );
}

#[test(tokio::test)]
async fn test_cleanup_does_not_expire_explicit_permanent_api_key() {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut config = AuthConfig::default();
    config.enable = true;
    config.database_path = tmp_dir.path().to_path_buf();
    config.api_key.default_ttl_seconds = 100;
    let db = AuthDatabase::new(config, "AdminPass123!", None).unwrap();

    let user = db
        .create_user("permanentttl", "TestPass123!", None, None, Some(false))
        .unwrap();

    let (api_key, key_info) = db
        .create_api_key(user.id, Some("never-expire"), None, Some(0), false)
        .unwrap();
    assert!(key_info.expires_at.is_none());

    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let deleted = db.cleanup_expired_api_keys().unwrap();
    assert_eq!(deleted, 0);

    let info = db.get_api_key_info(&key_info.id).unwrap();
    assert!(info.expires_at.is_none());
    assert!(
        db.authenticate_api_key_request(&api_key, None, "/peer-id")
            .is_ok()
    );
}

#[test(tokio::test)]
async fn test_update_system_config_applies_rate_limit_immediately() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("ratelive", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_, key_info) = db
        .create_api_key(user.id, Some("ratelive"), None, None, false)
        .unwrap();

    db.update_system_config("rate_limit_window_seconds", "60", Some(1))
        .unwrap();
    db.update_system_config("rate_limit_max_requests", "1", Some(1))
        .unwrap();

    assert!(
        db.check_rate_limit(
            Some(&key_info.id),
            Some("127.0.0.1"),
            Some("/runtime-rate-limit")
        )
        .unwrap()
    );
    assert!(matches!(
        db.check_rate_limit(
            Some(&key_info.id),
            Some("127.0.0.1"),
            Some("/runtime-rate-limit")
        ),
        Err(DatabaseError::RateLimitExceeded(_))
    ));
}

#[test(tokio::test)]
async fn test_cleanup_retains_counters_within_active_window() {
    // Legacy combo the startup validation would now reject: the
    // cleanup interval (1h) is shorter than the active window (24h).
    // Cleanup must still retain live counters instead of silently
    // lifting the limit early.
    let (db, dirs) = create_test_db_with_rate_limit(RateLimitConfig {
        enable: true,
        window_seconds: 86400,
        max_requests: 1,
        limit_by_key: true,
        limit_by_ip: false,
        cleanup_interval_seconds: 3600,
        sensitive_endpoints: vec![],
    })
    .await;

    let user = db
        .create_user("retain", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_, key_info) = db
        .create_api_key(user.id, Some("retain"), None, None, false)
        .unwrap();

    assert!(
        db.check_rate_limit(Some(&key_info.id), None, Some("/keep"))
            .unwrap()
    );

    // Age the counter two hours: still inside the 24h window, but
    // older than the 1h cleanup retention.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    {
        let conn =
            ave_actors::rusqlite::Connection::open(dirs.path().join("auth.db"))
                .expect("open auth.db");
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        conn.execute(
            "UPDATE rate_limits SET window_start = ?1 WHERE api_key_id = ?2",
            ave_actors::rusqlite::params![now - 7200, key_info.id],
        )
        .unwrap();
    }

    db.cleanup_rate_limits().unwrap();

    // The aged row must have survived: the quota stays exhausted.
    assert!(matches!(
        db.check_rate_limit(Some(&key_info.id), None, Some("/keep")),
        Err(DatabaseError::RateLimitExceeded(_))
    ));
}

#[test(tokio::test)]
async fn test_update_system_config_rejects_short_retention() {
    let (db, _dirs) = create_test_db();

    // Shrinking retention below the active 60s default window must fail:
    // live counters would be deleted while still gating requests.
    assert!(matches!(
        db.update_system_config(
            "rate_limit_cleanup_interval_seconds",
            "30",
            Some(1)
        ),
        Err(DatabaseError::Validation(_))
    ));

    // A retention covering the window is accepted.
    db.update_system_config(
        "rate_limit_cleanup_interval_seconds",
        "7200",
        Some(1),
    )
    .unwrap();
}

#[test(tokio::test)]
async fn test_update_system_config_applies_lockout_immediately() {
    let (db, _dirs) = create_test_db();

    db.update_system_config("max_login_attempts", "1", Some(1))
        .unwrap();
    db.update_system_config("lockout_duration_seconds", "60", Some(1))
        .unwrap();

    db.create_user("hotlockout", "TestPass123!", None, None, Some(false))
        .unwrap();

    assert!(matches!(
        db.verify_credentials("hotlockout", "WrongPass123!"),
        Err(DatabaseError::PermissionDenied(_))
    ));
    assert!(matches!(
        db.verify_credentials("hotlockout", "TestPass123!"),
        Err(DatabaseError::PermissionDenied(_))
    ));
}

#[test(tokio::test)]
async fn test_revoke_api_key() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (api_key, key_info) = db
        .create_api_key(user.id, Some("revoke"), None, None, false)
        .unwrap();

    // Revoke the key
    db.revoke_api_key(&key_info.id, None, None).unwrap();

    // Should no longer verify
    let result = db.authenticate_api_key_request(&api_key, None, "/peer-id");
    assert!(matches!(result, Err(DatabaseError::PermissionDenied(_))));
}

#[test(tokio::test)]
async fn test_management_key_creation_rolls_back_on_error() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("mgmt_atomic", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (old_api_key, old_key_info) = db
        .create_api_key(user.id, Some("mgmt_session"), None, None, true)
        .unwrap();

    let result = db.create_api_key(
        user.id,
        Some("mgmt_session_invalid"),
        None,
        Some(-1),
        true,
    );
    assert!(matches!(result, Err(DatabaseError::Validation(_))));

    let old_key_info = db.get_api_key_info(&old_key_info.id).unwrap();
    assert!(
        !old_key_info.revoked,
        "existing management key should remain active after rollback"
    );
    assert!(
        db.authenticate_api_key_request(&old_api_key, None, "/peer-id")
            .is_ok()
    );
}

#[test(tokio::test)]
async fn test_login_writes_audit_and_replaces_management_key() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("mgmt_audit", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (old_api_key, old_key_info) = db
        .create_api_key(user.id, Some("mgmt_session"), None, None, true)
        .unwrap();

    // The login path issues the management key, revokes the old one and
    // writes the audit row in the same transaction
    let (logged, _, _, new_api_key) = db
        .login_transactional(
            "mgmt_audit",
            "TestPass123!",
            Some("127.0.0.1"),
            Some("test-agent"),
            "mgmt_audit_session",
        )
        .unwrap();
    assert_eq!(logged.id, user.id);

    assert!(
        db.authenticate_api_key_request(&new_api_key, None, "/peer-id")
            .is_ok()
    );
    assert!(matches!(
        db.authenticate_api_key_request(&old_api_key, None, "/peer-id"),
        Err(DatabaseError::PermissionDenied(_))
    ));

    let old_key_info = db.get_api_key_info(&old_key_info.id).unwrap();
    assert!(old_key_info.revoked);

    // The success audit row references the freshly issued key
    let new_key_id = db
        .list_user_api_keys(user.id, false)
        .unwrap()
        .into_iter()
        .find(|k| k.is_management && !k.revoked)
        .map(|k| k.id)
        .unwrap();

    let logs = db
        .query_audit_logs_page(&AuditLogQuery {
            user_id: Some(user.id),
            api_key_id: Some(new_key_id),
            endpoint: Some("/login".to_string()),
            http_method: Some("POST".to_string()),
            ip_address: None,
            user_agent: None,
            success: Some(true),
            start_timestamp: None,
            end_timestamp: None,
            limit: Some(10),
            offset: Some(0),
            exclude_user_id: None,
            exclude_api_key_id: None,
            exclude_ip_address: None,
            exclude_endpoint: None,
        })
        .unwrap()
        .items;
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].action_type, "login_success");
}

#[test(tokio::test)]
async fn test_rotate_api_key_rolls_back_on_error() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("rotate_atomic", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (old_api_key, old_key_info) = db
        .create_api_key(user.id, Some("rotate_me"), None, None, false)
        .unwrap();

    let result = db.rotate_api_key_transactional(RotateApiKeyParams {
        key_id: &old_key_info.id,
        name: Some("invalid/name"),
        description: None,
        expires_in_seconds: None,
        revoked_by: Some(user.id),
        reason: Some("test rollback"),
        audit: None,
        owner_check: None,
    });
    assert!(matches!(result, Err(DatabaseError::Validation(_))));

    let old_key_info = db.get_api_key_info(&old_key_info.id).unwrap();
    assert!(
        !old_key_info.revoked,
        "original key should remain active after failed rotation"
    );
    assert!(
        db.authenticate_api_key_request(&old_api_key, None, "/peer-id")
            .is_ok()
    );
}

#[test(tokio::test)]
async fn test_rotate_api_key_transactional_writes_audit() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("rotate_audit", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_old_api_key, old_key_info) = db
        .create_api_key(user.id, Some("rotate_me"), None, None, false)
        .unwrap();

    let (_new_api_key, new_key_info) = db
        .rotate_api_key_transactional(RotateApiKeyParams {
            key_id: &old_key_info.id,
            name: None,
            description: None,
            expires_in_seconds: None,
            revoked_by: Some(user.id),
            reason: Some("test rotate"),
            owner_check: None,
            audit: Some(ave_http::auth::database_audit::AuditLogParams {
                user_id: Some(user.id),
                api_key_id: Some(&old_key_info.id),
                action_type: "api_key_rotated",
                endpoint: Some("/admin/api-keys/test/rotate"),
                http_method: Some("POST"),
                ip_address: Some("127.0.0.1"),
                user_agent: None,
                request_id: None,
                details: Some("{\"reason\":\"test rotate\"}"),
                success: true,
                error_message: None,
            }),
        })
        .unwrap();

    assert_ne!(new_key_info.id, old_key_info.id);
    assert!(db.get_api_key_info(&old_key_info.id).unwrap().revoked);

    let logs = db
        .query_audit_logs_page(&AuditLogQuery {
            user_id: Some(user.id),
            api_key_id: Some(old_key_info.id),
            endpoint: Some("/admin/api-keys/test/rotate".to_string()),
            http_method: Some("POST".to_string()),
            ip_address: None,
            user_agent: None,
            success: Some(true),
            start_timestamp: None,
            end_timestamp: None,
            limit: Some(10),
            offset: Some(0),
            exclude_user_id: None,
            exclude_api_key_id: None,
            exclude_ip_address: None,
            exclude_endpoint: None,
        })
        .unwrap()
        .items;
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].action_type, "api_key_rotated");
}

#[test(tokio::test)]
async fn test_rotate_foreign_key_rejected_inside_tx() {
    let (db, _dirs) = create_test_db();

    let owner = db
        .create_user("owner1", "TestPass123!", None, None, Some(false))
        .unwrap();
    let intruder = db
        .create_user("intruder1", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_old_api_key, old_key_info) = db
        .create_api_key(owner.id, Some("victim"), None, None, false)
        .unwrap();

    let result = db.rotate_api_key_transactional(RotateApiKeyParams {
        key_id: &old_key_info.id,
        name: None,
        description: None,
        expires_in_seconds: None,
        revoked_by: Some(intruder.id),
        reason: Some("theft"),
        audit: None,
        owner_check: Some((intruder.id, false)),
    });
    assert!(
        matches!(result, Err(DatabaseError::PermissionDenied(_))),
        "foreign rotation must be denied, got {:?}",
        result.as_ref().map(|_| ())
    );
    assert!(
        !db.get_api_key_info(&old_key_info.id).unwrap().revoked,
        "rejected rotation must not touch the key"
    );
}

#[test(tokio::test)]
async fn test_revoke_foreign_key_reports_not_found() {
    let (db, _dirs) = create_test_db();

    let owner = db
        .create_user("owner2", "TestPass123!", None, None, Some(false))
        .unwrap();
    let intruder = db
        .create_user("intruder2", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_old_api_key, old_key_info) = db
        .create_api_key(owner.id, Some("victim"), None, None, false)
        .unwrap();

    let result = db.revoke_api_key_transactional(
        &old_key_info.id,
        Some(intruder.id),
        None,
        None,
        Some((intruder.id, false)),
        false,
    );
    assert!(
        matches!(result, Err(DatabaseError::NotFound(_))),
        "foreign revoke must look like not found, got {:?}",
        result.as_ref().map(|_| ())
    );
    assert!(
        !db.get_api_key_info(&old_key_info.id).unwrap().revoked,
        "rejected revoke must not touch the key"
    );
}

#[test(tokio::test)]
async fn test_queued_audit_log_eventually_lands() {
    use std::time::{Duration, Instant};

    let (db, _dirs) = create_test_db();
    let db = Arc::new(db);
    db.audit_async(ave_http::auth::database_audit::QueuedAuditLog {
        user_id: None,
        api_key_id: None,
        action_type: "flush_check",
        endpoint: Some("/test".to_string()),
        http_method: Some("GET".to_string()),
        ip_address: None,
        user_agent: None,
        request_id: Some("req-flush-1".to_string()),
        details: None,
        success: true,
        error_message: None,
    });

    // The background worker owns the timing: poll instead of
    // assuming the write already happened.
    let query = AuditLogQuery {
        user_id: None,
        api_key_id: None,
        endpoint: Some("/test".to_string()),
        http_method: None,
        ip_address: None,
        user_agent: None,
        success: None,
        start_timestamp: None,
        end_timestamp: None,
        limit: Some(10),
        offset: Some(0),
        exclude_user_id: None,
        exclude_api_key_id: None,
        exclude_ip_address: None,
        exclude_endpoint: None,
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let page = db.query_audit_logs_page(&query).unwrap();
        if page.total >= 1 {
            break;
        }
        assert!(Instant::now() < deadline, "queued audit log never landed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[test(tokio::test)]
async fn test_audit_page_total_comes_with_the_page() {
    let (db, _dirs) = create_test_db();

    for i in 0..3 {
        db.create_audit_log(ave_http::auth::database_audit::AuditLogParams {
            user_id: None,
            api_key_id: None,
            action_type: "page_check",
            endpoint: Some("/test"),
            http_method: Some("GET"),
            ip_address: None,
            user_agent: None,
            request_id: Some(&format!("req-{i}")),
            details: None,
            success: true,
            error_message: None,
        })
        .unwrap();
    }

    let page = db
        .query_audit_logs_page(&AuditLogQuery {
            user_id: None,
            api_key_id: None,
            endpoint: Some("/test".to_string()),
            http_method: None,
            ip_address: None,
            user_agent: None,
            success: None,
            start_timestamp: None,
            end_timestamp: None,
            limit: Some(2),
            offset: Some(0),
            exclude_user_id: None,
            exclude_api_key_id: None,
            exclude_ip_address: None,
            exclude_endpoint: None,
        })
        .unwrap();
    assert_eq!(page.items.len(), 2);
    assert_eq!(page.total, 3);
    assert!(page.has_more);
}

#[test(tokio::test)]
async fn test_list_user_api_keys() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    db.create_api_key(user.id, Some("key1"), None, None, false)
        .unwrap();
    db.create_api_key(user.id, Some("key2"), None, None, false)
        .unwrap();

    let keys = db.list_user_api_keys(user.id, false).unwrap();

    assert_eq!(keys.len(), 2);
}

#[test(tokio::test)]
async fn test_api_key_last_used_tracking() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (api_key, key_info) = db
        .create_api_key(user.id, Some("tracking"), None, None, false)
        .unwrap();

    assert!(key_info.last_used_at.is_none());

    // Use the key
    db.authenticate_api_key_request(&api_key, None, "/peer-id")
        .unwrap();

    // Check it was tracked
    let keys = db.list_user_api_keys(user.id, false).unwrap();
    let used_key = keys.iter().find(|k| k.id == key_info.id).unwrap();

    assert!(used_key.last_used_at.is_some());
}

#[test(tokio::test)]
async fn test_authenticate_api_key_request_updates_last_used_ip() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("auth_pipeline", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (api_key, key_info) = db
        .create_api_key(user.id, Some("pipeline"), None, None, false)
        .unwrap();

    let ctx = db
        .authenticate_api_key_request(&api_key, Some("127.0.0.1"), "/peer-id")
        .unwrap();

    assert_eq!(ctx.api_key_id, key_info.id);
    assert_eq!(ctx.ip_address.as_deref(), Some("127.0.0.1"));

    let updated = db.get_api_key_info(&key_info.id).unwrap();
    assert!(updated.last_used_at.is_some());
    assert_eq!(updated.last_used_ip.as_deref(), Some("127.0.0.1"));
}

#[test(tokio::test)]
async fn test_apply_ttl_to_legacy_api_keys() {
    let dir = tempfile::tempdir().expect("auth temp dir");
    let path = dir.path().to_path_buf();
    let base_config = AuthConfig {
        durability: false,
        enable: true,
        database_path: path,
        superadmin: "admin".to_string(),
        api_key: ApiKeyConfig {
            default_ttl_seconds: 0,
            max_keys_per_user: 10,
            prefix: "ave_node_".to_string(),
        },
        lockout: LockoutConfig {
            max_attempts: 5,
            duration_seconds: 900,
        },
        rate_limit: RateLimitConfig {
            enable: true,
            window_seconds: 60,
            max_requests: 10_000,
            limit_by_key: true,
            limit_by_ip: true,
            cleanup_interval_seconds: 3600,
            sensitive_endpoints: vec![],
        },
        session: SessionConfig {
            audit_enable: true,
            audit_retention_days: 90,
            audit_max_entries: 1_000_000,
        },
    };

    let db =
        AuthDatabase::new(base_config.clone(), "AdminPass123!", None).unwrap();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_, key_info) = db
        .create_api_key(user.id, Some("perm_effective"), None, None, false)
        .unwrap();

    // Verify no expiration was set
    let info = db.get_api_key_info(&key_info.id).unwrap();
    assert!(info.expires_at.is_none());

    drop(db);

    // Re-open the same database with a runtime default TTL; cleanup must not
    // retroactively assign expirations to existing keys.
    let mut cleanup_config = base_config;
    cleanup_config.api_key.default_ttl_seconds = 100;
    let db = AuthDatabase::new(cleanup_config, "AdminPass123!", None).unwrap();
    let _ = db.cleanup_expired_api_keys().unwrap();
    let info = db.get_api_key_info(&key_info.id).unwrap();

    assert!(info.expires_at.is_none());
}

#[test(tokio::test)]
async fn test_api_key_without_plan_has_unlimited_monthly_quota() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("quota_unlimited", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (api_key, key_info) = db
        .create_api_key(user.id, Some("no_plan"), None, None, false)
        .unwrap();

    for _ in 0..550 {
        db.authenticate_api_key_request(&api_key, None, "/peer-id")
            .unwrap();
    }

    let status = db.get_api_key_quota_status(&key_info.id, None).unwrap();
    assert!(!status.has_quota);
    assert!(status.plan_id.is_none());
    assert!(status.effective_limit.is_none());
    assert_eq!(status.used_events, 550);
}

#[test(tokio::test)]
async fn test_monthly_quota_enforced_when_plan_assigned() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("quota_limited", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (api_key, key_info) = db
        .create_api_key(user.id, Some("with_plan"), None, None, false)
        .unwrap();

    db.create_usage_plan("basic", "Basic", None, 2).unwrap();
    db.assign_api_key_plan(&key_info.id, Some("basic"), Some(1))
        .unwrap();

    db.authenticate_api_key_request(&api_key, None, "/peer-id")
        .unwrap();
    db.authenticate_api_key_request(&api_key, None, "/peer-id")
        .unwrap();

    let third = db.authenticate_api_key_request(&api_key, None, "/peer-id");
    assert!(matches!(third, Err(DatabaseError::RateLimitExceeded(_))));

    let status = db.get_api_key_quota_status(&key_info.id, None).unwrap();
    assert!(status.has_quota);
    assert_eq!(status.plan_id.as_deref(), Some("basic"));
    assert_eq!(status.effective_limit, Some(2));
    assert_eq!(status.used_events, 2);
    assert_eq!(status.remaining_events, Some(0));
}

#[test(tokio::test)]
async fn test_monthly_quota_concurrent_requests_respect_limit() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user(
            "quota_concurrent",
            "TestPass123!",
            None,
            None,
            Some(false),
        )
        .unwrap();
    let (api_key, key_info) = db
        .create_api_key(user.id, Some("quota_concurrent"), None, None, false)
        .unwrap();

    db.create_usage_plan("single", "Single", None, 1).unwrap();
    db.assign_api_key_plan(&key_info.id, Some("single"), Some(1))
        .unwrap();

    let workers = 4;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);

    for _ in 0..workers {
        let db = db.clone();
        let barrier = Arc::clone(&barrier);
        let api_key = api_key.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            db.authenticate_api_key_request(&api_key, None, "/peer-id")
        }));
    }

    let mut allowed = 0;
    let mut rejected = 0;

    for handle in handles {
        match handle.join().unwrap() {
            Ok(_) => allowed += 1,
            Err(DatabaseError::RateLimitExceeded(_)) => rejected += 1,
            other => panic!("unexpected concurrent quota result: {:?}", other),
        }
    }

    assert_eq!(allowed, 1);
    assert_eq!(rejected, workers - 1);

    let status = db.get_api_key_quota_status(&key_info.id, None).unwrap();
    assert_eq!(status.used_events, 1);
    assert_eq!(status.remaining_events, Some(0));
}

#[test(tokio::test)]
async fn test_quota_extension_adds_capacity() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("quota_extension", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (api_key, key_info) = db
        .create_api_key(user.id, Some("ext_plan"), None, None, false)
        .unwrap();

    db.create_usage_plan("starter", "Starter", None, 2).unwrap();
    db.assign_api_key_plan(&key_info.id, Some("starter"), Some(1))
        .unwrap();

    db.authenticate_api_key_request(&api_key, None, "/peer-id")
        .unwrap();
    db.authenticate_api_key_request(&api_key, None, "/peer-id")
        .unwrap();
    assert!(matches!(
        db.authenticate_api_key_request(&api_key, None, "/peer-id"),
        Err(DatabaseError::RateLimitExceeded(_))
    ));

    db.add_quota_extension(
        &key_info.id,
        500,
        None,
        Some("manual extension"),
        Some(1),
    )
    .unwrap();

    db.authenticate_api_key_request(&api_key, None, "/peer-id")
        .unwrap();
    let status = db.get_api_key_quota_status(&key_info.id, None).unwrap();
    assert_eq!(status.plan_limit, Some(2));
    assert_eq!(status.extensions_total, 500);
    assert_eq!(status.effective_limit, Some(502));
    assert_eq!(status.used_events, 3);
}

#[test(tokio::test)]
async fn test_cannot_assign_plan_to_management_key() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("quota_mgmt_plan", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_api_key, mgmt_key_info) = db
        .create_api_key(user.id, Some("mgmt_key"), None, None, true)
        .unwrap();

    db.create_usage_plan("mgmt_test", "Mgmt test", None, 10)
        .unwrap();

    let result =
        db.assign_api_key_plan(&mgmt_key_info.id, Some("mgmt_test"), Some(1));
    assert!(matches!(result, Err(DatabaseError::Validation(_))));
}

#[test(tokio::test)]
async fn test_management_key_does_not_consume_monthly_quota() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("quota_mgmt_skip", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (api_key, mgmt_key_info) = db
        .create_api_key(user.id, Some("mgmt_key2"), None, None, true)
        .unwrap();

    for _ in 0..20 {
        db.authenticate_api_key_request(&api_key, None, "/peer-id")
            .unwrap();
    }

    let status = db
        .get_api_key_quota_status(&mgmt_key_info.id, None)
        .unwrap();
    assert!(!status.has_quota);
    assert!(status.plan_id.is_none());
    assert_eq!(status.used_events, 0);
}

#[test(tokio::test)]
async fn test_transfer_api_key_quota_state_moves_plan_usage_and_extensions() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("quota_rotation", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (old_api_key, old_key_info) = db
        .create_api_key(user.id, Some("old_rotation_key"), None, None, false)
        .unwrap();
    db.create_usage_plan("rotation", "Rotation", None, 5)
        .unwrap();
    db.assign_api_key_plan(&old_key_info.id, Some("rotation"), Some(1))
        .unwrap();
    db.authenticate_api_key_request(&old_api_key, None, "/peer-id")
        .unwrap();
    db.add_quota_extension(&old_key_info.id, 3, None, Some("carry"), Some(1))
        .unwrap();

    let (_new_api_key, new_key_info) = db
        .rotate_api_key_transactional(RotateApiKeyParams {
            key_id: &old_key_info.id,
            name: Some("new_rotation_key"),
            description: None,
            expires_in_seconds: None,
            revoked_by: Some(1),
            reason: Some("rotation"),
            audit: None,
            owner_check: None,
        })
        .unwrap();

    let new_status =
        db.get_api_key_quota_status(&new_key_info.id, None).unwrap();
    assert!(new_status.has_quota);
    assert_eq!(new_status.plan_id.as_deref(), Some("rotation"));
    assert_eq!(new_status.used_events, 1);
    assert_eq!(new_status.extensions_total, 3);
    assert_eq!(new_status.effective_limit, Some(8));

    let old_info = db.get_api_key_info(&old_key_info.id).unwrap();
    assert!(old_info.plan_id.is_none());

    let old_status =
        db.get_api_key_quota_status(&old_key_info.id, None).unwrap();
    assert!(!old_status.has_quota);
    assert_eq!(old_status.used_events, 0);
    assert_eq!(old_status.extensions_total, 0);
}

#[test(tokio::test)]
async fn test_update_usage_plan_duplicate_name_returns_duplicate() {
    let (db, _dirs) = create_test_db();

    db.create_usage_plan("starter", "Starter", None, 10)
        .unwrap();
    db.create_usage_plan("pro", "Pro", None, 100).unwrap();

    let result = db.update_usage_plan("starter", Some("Pro"), None, None);
    assert!(matches!(result, Err(DatabaseError::Duplicate(_))));
}

// =============================================================================
// PERMISSION TESTS
// =============================================================================

#[test(tokio::test)]
async fn test_set_role_permission() {
    let (db, _dirs) = create_test_db();

    let role = db.create_role("editor", None).unwrap();

    // Grant read permission on subjects
    db.set_role_permission(role.id, "node_subject", "get", true)
        .unwrap();

    let permissions = db.get_role_permissions(role.id).unwrap();

    let perm = permissions
        .iter()
        .find(|p| p.resource == "node_subject" && p.action == "get")
        .unwrap();

    assert!(perm.allowed);
}

#[test(tokio::test)]
async fn test_set_user_permission_override() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();

    // Set user-specific permission
    db.set_user_permission(user.id, "admin_users", "put", false, None)
        .unwrap();

    let permissions = db.get_user_permissions(user.id).unwrap();

    let perm = permissions
        .iter()
        .find(|p| p.resource == "admin_users" && p.action == "put")
        .unwrap();

    assert!(!perm.allowed);
}

#[test(tokio::test)]
async fn test_user_effective_permissions() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let role = db.create_role("editor", None).unwrap();

    // Role grants read on events
    db.set_role_permission(role.id, "node_subject", "get", true)
        .unwrap();
    db.assign_role_to_user(user.id, role.id, None).unwrap();

    let permissions = db.get_user_effective_permissions(user.id).unwrap();

    let perm = permissions
        .iter()
        .find(|p| p.resource == "node_subject" && p.action == "get");

    assert!(perm.is_some());
    assert!(perm.unwrap().allowed);
}

#[test(tokio::test)]
async fn test_user_override_denies_role_permission() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let role = db.create_role("editor", None).unwrap();

    // Role grants permission
    db.set_role_permission(role.id, "node_subject", "delete", true)
        .unwrap();
    db.assign_role_to_user(user.id, role.id, None).unwrap();

    // User override denies it
    db.set_user_permission(user.id, "node_subject", "delete", false, None)
        .unwrap();

    let permissions = db.get_user_effective_permissions(user.id).unwrap();

    let perm = permissions
        .iter()
        .find(|p| p.resource == "node_subject" && p.action == "delete")
        .unwrap();

    assert!(!perm.allowed);
}

// =============================================================================
// RATE LIMITING TESTS
// =============================================================================

#[test(tokio::test)]
async fn test_rate_limit_within_limit() {
    let (db, _dirs) = create_test_db();

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_, key_info) = db
        .create_api_key(user.id, Some("rate1"), None, None, false)
        .unwrap();

    // Make 10 requests (well under limit of 100)
    for _ in 0..10 {
        let result = db.check_rate_limit(
            Some(&key_info.id),
            Some("127.0.0.1"),
            Some("/api/test"),
        );
        assert!(result.is_ok());
    }
}

#[test(tokio::test)]
async fn test_rate_limit_exceeded() {
    let rate_limit = RateLimitConfig {
        enable: true,
        window_seconds: 60,
        max_requests: 100,
        limit_by_key: true,
        limit_by_ip: true,
        cleanup_interval_seconds: 3600,
        sensitive_endpoints: vec![],
    };

    let (db, _dirs) = create_test_db_with_rate_limit(rate_limit).await;

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_, key_info) = db
        .create_api_key(user.id, Some("rate2"), None, None, false)
        .unwrap();

    // Hit rate limit (100 requests)
    for _ in 0..100 {
        let _ = db.check_rate_limit(
            Some(&key_info.id),
            Some("127.0.0.1"),
            Some("/api/test"),
        );
    }

    // 101st request should fail
    let result = db.check_rate_limit(
        Some(&key_info.id),
        Some("127.0.0.1"),
        Some("/api/test"),
    );
    assert!(matches!(result, Err(DatabaseError::RateLimitExceeded(_))));
}

#[test(tokio::test)]
async fn test_rate_limit_concurrent_requests_respect_limit() {
    let rate_limit = RateLimitConfig {
        enable: true,
        window_seconds: 60,
        max_requests: 1,
        limit_by_key: true,
        limit_by_ip: true,
        cleanup_interval_seconds: 3600,
        sensitive_endpoints: vec![],
    };

    let (db, _dirs) = create_test_db_with_rate_limit(rate_limit).await;

    let user = db
        .create_user(
            "rate_limit_concurrent",
            "TestPass123!",
            None,
            None,
            Some(false),
        )
        .unwrap();
    let (_, key_info) = db
        .create_api_key(user.id, Some("rate_concurrent"), None, None, false)
        .unwrap();

    let workers = 4;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);

    for _ in 0..workers {
        let db = db.clone();
        let barrier = Arc::clone(&barrier);
        let key_id = key_info.id.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            db.check_rate_limit(
                Some(&key_id),
                Some("127.0.0.1"),
                Some("/api/test"),
            )
        }));
    }

    let mut allowed = 0;
    let mut rejected = 0;

    for handle in handles {
        match handle.join().unwrap() {
            Ok(true) => allowed += 1,
            Err(DatabaseError::RateLimitExceeded(_)) => rejected += 1,
            other => {
                panic!("unexpected concurrent rate limit result: {:?}", other)
            }
        }
    }

    assert_eq!(allowed, 1);
    assert_eq!(rejected, workers - 1);
}

#[test(tokio::test)]
async fn test_rate_limit_by_ip_only() {
    let rate_limit = RateLimitConfig {
        enable: true,
        window_seconds: 60,
        max_requests: 2,
        limit_by_key: false,
        limit_by_ip: true,
        cleanup_interval_seconds: 3600,
        sensitive_endpoints: vec![],
    };

    let (db, _dirs) = create_test_db_with_rate_limit(rate_limit).await;

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_, key1) = db
        .create_api_key(user.id, Some("rlip1"), None, None, false)
        .unwrap();
    let (_, key2) = db
        .create_api_key(user.id, Some("rlip2"), None, None, false)
        .unwrap();

    // Two requests from same IP should pass
    assert!(
        db.check_rate_limit(
            Some(&key1.id),
            Some("127.0.0.1"),
            Some("/api/test")
        )
        .is_ok()
    );
    assert!(
        db.check_rate_limit(
            Some(&key1.id),
            Some("127.0.0.1"),
            Some("/api/test")
        )
        .is_ok()
    );

    // Third request from same IP but different key should exceed (IP-only limit)
    let result = db.check_rate_limit(
        Some(&key2.id),
        Some("127.0.0.1"),
        Some("/api/test"),
    );
    assert!(matches!(result, Err(DatabaseError::RateLimitExceeded(_))));
}

#[test(tokio::test)]
async fn test_rate_limit_by_key_only() {
    let rate_limit = RateLimitConfig {
        enable: true,
        window_seconds: 60,
        max_requests: 1,
        limit_by_key: true,
        limit_by_ip: false,
        cleanup_interval_seconds: 3600,
        sensitive_endpoints: vec![],
    };

    let (db, _dirs) = create_test_db_with_rate_limit(rate_limit).await;

    let user = db
        .create_user("testuser", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_, key_info) = db
        .create_api_key(user.id, Some("rlkey"), None, None, false)
        .unwrap();

    // First request from any IP should pass
    assert!(
        db.check_rate_limit(
            Some(&key_info.id),
            Some("10.0.0.1"),
            Some("/api/test")
        )
        .is_ok()
    );

    // Second request with the same key but different IP should still be limited
    let result = db.check_rate_limit(
        Some(&key_info.id),
        Some("10.0.0.2"),
        Some("/api/test"),
    );
    assert!(matches!(result, Err(DatabaseError::RateLimitExceeded(_))));
}

#[test(tokio::test)]
async fn test_rate_limit_without_identifiers_never_forms_global_bucket() {
    let rate_limit = RateLimitConfig {
        enable: true,
        window_seconds: 60,
        max_requests: 1,
        limit_by_key: false,
        limit_by_ip: false,
        cleanup_interval_seconds: 3600,
        sensitive_endpoints: vec![],
    };

    let (db, _dirs) = create_test_db_with_rate_limit(rate_limit).await;

    // With both dimensions disabled there is no identifier to bucket by;
    // requests must pass instead of sharing a single global bucket that
    // anyone could exhaust (denial of service on the node's auth surface).
    for i in 1..=5 {
        assert!(
            db.check_rate_limit(None, Some("10.0.0.1"), Some("/login"))
                .is_ok(),
            "request {i} without an identifier must not be globally limited"
        );
    }
}

#[test(tokio::test)]
async fn test_rate_limit_by_both_key_and_ip() {
    let rate_limit = RateLimitConfig {
        enable: true,
        window_seconds: 60,
        max_requests: 2,
        limit_by_key: true,
        limit_by_ip: true,
        cleanup_interval_seconds: 3600,
        sensitive_endpoints: vec![],
    };

    let (db, _dirs) = create_test_db_with_rate_limit(rate_limit).await;

    let user1 = db
        .create_user("user1", "TestPass123!", None, None, Some(false))
        .unwrap();
    let user2 = db
        .create_user("user2", "TestPass123!", None, None, Some(false))
        .unwrap();

    let (_, key1) = db
        .create_api_key(user1.id, Some("key1"), None, None, false)
        .unwrap();
    let (_, key2) = db
        .create_api_key(user2.id, Some("key2"), None, None, false)
        .unwrap();

    // Scenario 1: Same key, different IPs - each IP should have independent limit
    assert!(
        db.check_rate_limit(
            Some(&key1.id),
            Some("10.0.0.1"),
            Some("/api/test")
        )
        .is_ok(),
        "First request from key1@10.0.0.1 should pass"
    );
    assert!(
        db.check_rate_limit(
            Some(&key1.id),
            Some("10.0.0.1"),
            Some("/api/test")
        )
        .is_ok(),
        "Second request from key1@10.0.0.1 should pass"
    );
    assert!(
        db.check_rate_limit(
            Some(&key1.id),
            Some("10.0.0.1"),
            Some("/api/test")
        )
        .is_err(),
        "Third request from key1@10.0.0.1 should exceed limit"
    );

    // Same key from different IP should work (independent counter)
    assert!(
        db.check_rate_limit(
            Some(&key1.id),
            Some("10.0.0.2"),
            Some("/api/test")
        )
        .is_ok(),
        "First request from key1@10.0.0.2 should pass (different IP)"
    );
    assert!(
        db.check_rate_limit(
            Some(&key1.id),
            Some("10.0.0.2"),
            Some("/api/test")
        )
        .is_ok(),
        "Second request from key1@10.0.0.2 should pass"
    );

    // Scenario 2: Different keys, same IP - each key should have independent limit
    assert!(
        db.check_rate_limit(
            Some(&key2.id),
            Some("192.168.1.1"),
            Some("/api/test")
        )
        .is_ok(),
        "First request from key2@192.168.1.1 should pass"
    );
    assert!(
        db.check_rate_limit(
            Some(&key2.id),
            Some("192.168.1.1"),
            Some("/api/test")
        )
        .is_ok(),
        "Second request from key2@192.168.1.1 should pass"
    );
    assert!(
        db.check_rate_limit(
            Some(&key2.id),
            Some("192.168.1.1"),
            Some("/api/test")
        )
        .is_err(),
        "Third request from key2@192.168.1.1 should exceed limit"
    );

    // Different key from same IP should work (independent counter)
    assert!(
        db.check_rate_limit(
            Some(&key1.id),
            Some("192.168.1.1"),
            Some("/api/test")
        )
        .is_ok(),
        "First request from key1@192.168.1.1 should pass (different key)"
    );

    // Scenario 3: Verify that limit is per (key, IP) combination
    // key1 from 10.0.0.2 already has 2 requests, should fail on 3rd
    assert!(
        db.check_rate_limit(
            Some(&key1.id),
            Some("10.0.0.2"),
            Some("/api/test")
        )
        .is_err(),
        "Third request from key1@10.0.0.2 should exceed limit"
    );
}

// =============================================================================
// AUDIT LOG TESTS
// =============================================================================

#[test(tokio::test)]
async fn test_audit_logging_disabled() {
    let session = SessionConfig {
        audit_enable: false,
        audit_retention_days: 90,
        audit_max_entries: 1_000_000,
    };

    let dir = tempfile::tempdir().expect("Can not create temporal directory");
    let path = dir.path().to_path_buf();

    let config = AuthConfig {
        durability: false,
        enable: true,
        database_path: path,
        superadmin: "admin".to_string(),
        api_key: ApiKeyConfig {
            default_ttl_seconds: 0,
            max_keys_per_user: 10,
            prefix: "ave_node_".to_string(),
        },
        lockout: LockoutConfig {
            max_attempts: 5,
            duration_seconds: 900,
        },
        rate_limit: RateLimitConfig {
            enable: true,
            window_seconds: 60,
            max_requests: 100,
            limit_by_key: true,
            limit_by_ip: true,
            cleanup_interval_seconds: 3600,
            sensitive_endpoints: vec![],
        },
        session,
    };

    let db = AuthDatabase::new(config, "AdminPass123!", None).unwrap();

    // Attempt to log should be a no-op when audit is disabled
    let log_id = db
        .create_audit_log(ave_http::auth::database_audit::AuditLogParams {
            user_id: None,
            api_key_id: None,
            action_type: "login",
            endpoint: Some("/login"),
            http_method: Some("POST"),
            ip_address: None,
            user_agent: None,
            request_id: None,
            details: None,
            success: true,
            error_message: None,
        })
        .unwrap();
    assert_eq!(log_id, 0);

    let query = AuditLogQuery {
        user_id: None,
        api_key_id: None,
        endpoint: None,
        http_method: None,
        ip_address: None,
        success: None,
        user_agent: None,
        start_timestamp: None,
        end_timestamp: None,
        limit: None,
        offset: None,
        exclude_user_id: None,
        exclude_api_key_id: None,
        exclude_ip_address: None,
        exclude_endpoint: None,
    };

    let logs = db.query_audit_logs_page(&query).unwrap().items;
    assert!(logs.is_empty());
}

#[test(tokio::test)]
async fn test_log_api_request_enabled() {
    let mut config = AuthConfig::default();

    let dir = tempfile::tempdir().expect("Can not create temporal directory");
    let path = dir.path().to_path_buf();

    config.enable = true;
    config.session.audit_enable = true;
    config.database_path = path;

    let db = AuthDatabase::new(config, "AdminPass123!", None).unwrap();

    let user = db
        .create_user("apiuser", "Pass123!", None, None, Some(false))
        .unwrap();
    let (_, key) = db
        .create_api_key(user.id, Some("test_key"), None, None, false)
        .unwrap();

    let ctx = AuthContext {
        user_id: user.id,
        username: user.username.clone(),
        roles: vec![],
        permissions: vec![],
        api_key_id: key.id,
        is_management_key: false,
        ip_address: Some("127.0.0.1".to_string()),
    };

    let log_id = db
        .log_api_request(
            &ctx,
            ave_http::auth::database_audit::ApiRequestParams {
                path: "/api/test",
                method: "GET",
                ip_address: ctx.ip_address.as_deref(),
                user_agent: Some("tester"),
                request_id: "req-123",
                success: true,
                error_message: None,
            },
        )
        .unwrap();
    assert_ne!(log_id, 0);

    let query = AuditLogQuery {
        user_id: Some(user.id),
        api_key_id: None,
        endpoint: None,
        http_method: None,
        ip_address: None,
        success: Some(true),
        start_timestamp: None,
        user_agent: None,
        end_timestamp: None,
        limit: None,
        offset: None,
        exclude_user_id: None,
        exclude_api_key_id: None,
        exclude_ip_address: None,
        exclude_endpoint: None,
    };

    let logs = db.query_audit_logs_page(&query).unwrap().items;
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].endpoint.as_deref(), Some("/api/test"));
    assert_eq!(logs[0].http_method.as_deref(), Some("GET"));
}

#[test(tokio::test)]
async fn test_log_api_request_always_enabled() {
    // SECURITY: Audit logging is now ALWAYS enabled for full traceability
    // This test verifies that all requests are logged regardless of config
    let mut config = AuthConfig::default();

    let dir = tempfile::tempdir().expect("Can not create temporal directory");
    let path = dir.path().to_path_buf();

    config.enable = true;
    config.session.audit_enable = true;
    config.database_path = path;

    let db = AuthDatabase::new(config, "AdminPass123!", None).unwrap();

    let user = db
        .create_user("apiuser", "Pass123!", None, None, Some(false))
        .unwrap();
    let (_, key) = db
        .create_api_key(user.id, Some("test_key2"), None, None, false)
        .unwrap();

    let ctx = AuthContext {
        user_id: user.id,
        username: user.username.clone(),
        roles: vec![],
        permissions: vec![],
        api_key_id: key.id,
        is_management_key: false,
        ip_address: Some("127.0.0.1".to_string()),
    };

    let log_id = db
        .log_api_request(
            &ctx,
            ave_http::auth::database_audit::ApiRequestParams {
                path: "/api/test",
                method: "POST",
                ip_address: ctx.ip_address.as_deref(),
                user_agent: None,
                request_id: "req-456",
                success: false,
                error_message: Some("HTTP 500"),
            },
        )
        .unwrap();
    // Verify log was created (log_id > 0 means it was logged)
    assert!(log_id > 0, "Audit logging should always be active");

    let query = AuditLogQuery {
        user_id: Some(user.id),
        api_key_id: None,
        endpoint: None,
        http_method: None,
        ip_address: None,
        success: None,
        start_timestamp: None,
        user_agent: None,
        end_timestamp: None,
        limit: None,
        offset: None,
        exclude_user_id: None,
        exclude_api_key_id: None,
        exclude_ip_address: None,
        exclude_endpoint: None,
    };

    let logs = db.query_audit_logs_page(&query).unwrap().items;
    assert_eq!(logs.len(), 1, "Should have logged exactly one request");
    assert_eq!(logs[0].endpoint.as_deref(), Some("/api/test"));
    assert_eq!(logs[0].http_method.as_deref(), Some("POST"));
}

// =============================================================================
// SYSTEM CONFIG TESTS
// =============================================================================

#[test(tokio::test)]
async fn test_list_system_config() {
    let (db, _dirs) = create_test_db();

    let config = db.list_system_config().unwrap();

    // Should expose system config entries
    assert!(!config.is_empty());
}

#[test(tokio::test)]
async fn test_update_system_config() {
    let (db, _dirs) = create_test_db();

    let result = db.update_system_config("unknown_key", "1", None);

    assert!(result.is_err());
}

/// Test endpoint-specific rate limiting with sensitive endpoints
#[test(tokio::test)]
async fn test_endpoint_specific_rate_limiting() {
    let rate_limit = RateLimitConfig {
        enable: true,
        window_seconds: 60,
        max_requests: 100, // Default limit: 100 requests
        limit_by_key: false,
        limit_by_ip: true,
        cleanup_interval_seconds: 3600,
        sensitive_endpoints: vec![
            EndpointRateLimit {
                endpoint: "/login".to_string(),
                max_requests: 5, // Login limited to 5 requests
                window_seconds: None, // Use default window
            },
            EndpointRateLimit {
                endpoint: "/change-password".to_string(),
                max_requests: 3, // Password change limited to 3 requests
                window_seconds: Some(120), // Custom 2-minute window
            },
        ],
    };

    let (db, _dirs) = create_test_db_with_rate_limit(rate_limit).await;

    // Test 1: Regular endpoint should allow 100 requests
    for i in 1..=100 {
        assert!(
            db.check_rate_limit(None, Some("1.2.3.4"), Some("/api/regular"))
                .is_ok(),
            "Regular endpoint request {} should pass",
            i
        );
    }

    // 101st request should fail
    let result =
        db.check_rate_limit(None, Some("1.2.3.4"), Some("/api/regular"));
    assert!(
        matches!(result, Err(DatabaseError::RateLimitExceeded(_))),
        "Regular endpoint should be rate limited at 100 requests"
    );

    // Test 2: /login endpoint should only allow 5 requests
    for i in 1..=5 {
        assert!(
            db.check_rate_limit(None, Some("2.3.4.5"), Some("/login"))
                .is_ok(),
            "/login request {} should pass",
            i
        );
    }

    // 6th request should fail
    let result = db.check_rate_limit(None, Some("2.3.4.5"), Some("/login"));
    assert!(
        matches!(result, Err(DatabaseError::RateLimitExceeded(_))),
        "/login should be rate limited at 5 requests"
    );

    // Test 3: /change-password should only allow 3 requests
    for i in 1..=3 {
        assert!(
            db.check_rate_limit(
                None,
                Some("3.4.5.6"),
                Some("/change-password")
            )
            .is_ok(),
            "/change-password request {} should pass",
            i
        );
    }

    // 4th request should fail
    let result =
        db.check_rate_limit(None, Some("3.4.5.6"), Some("/change-password"));
    assert!(
        matches!(result, Err(DatabaseError::RateLimitExceeded(_))),
        "/change-password should be rate limited at 3 requests"
    );

    // Test 4: Different IP should have independent limits
    assert!(
        db.check_rate_limit(None, Some("4.5.6.7"), Some("/login"))
            .is_ok(),
        "Different IP should have independent /login limit"
    );
}

#[test(tokio::test)]
async fn test_concurrent_failed_logins_increment_attempts_atomically() {
    let (db, _dirs) = create_test_db();
    let db = Arc::new(db);
    let user = db
        .create_user(
            "concurrent_lockout_user",
            "TestPass123!",
            None,
            None,
            None,
        )
        .unwrap();

    // create_test_db configures lockout after 5 failed attempts
    let max_attempts = 5;
    let mut handles = Vec::new();
    for _ in 0..max_attempts {
        let db = db.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            db.verify_credentials("concurrent_lockout_user", "WrongPass123!")
        }));
    }
    for handle in handles {
        let result = handle.await.unwrap();
        assert!(
            matches!(result, Err(DatabaseError::PermissionDenied(_))),
            "failed login must be a generic permission error: {result:?}"
        );
    }

    let locked = db.get_user_by_id(user.id).unwrap();
    assert_eq!(
        locked.failed_login_attempts, max_attempts,
        "every failed login must be counted exactly once (no lost updates)"
    );
    assert!(
        locked.locked_until.is_some(),
        "account must lock exactly at the configured threshold"
    );
}

/// `login_transactional` runs verification, the role/permission snapshot and
/// the management key issuance in one transaction: the key works right away,
/// a second login rotates it, and failures feed the lockout counter.
#[test(tokio::test)]
async fn test_login_transactional_issues_snapshots_and_rotates() {
    let (db, _dirs) = create_test_db();
    let user = db
        .create_user("login_tx_user", "TestPass123!", None, None, Some(false))
        .unwrap();
    let role = db.create_role("login_tx_role", None).unwrap();
    db.set_role_permission(role.id, "node_subject", "get", true)
        .unwrap();
    db.assign_role_to_user(user.id, role.id, None).unwrap();

    // Successful login: key issued and roles/permissions snapshot together
    let (logged, roles, perms, key1) = db
        .login_transactional(
            "login_tx_user",
            "TestPass123!",
            None,
            None,
            "login_tx_user_session",
        )
        .unwrap();
    assert_eq!(logged.id, user.id);
    assert_eq!(roles, vec!["login_tx_role".to_string()]);
    assert!(perms.iter().any(|p| p.resource == "node_subject"
        && p.action == "get"
        && p.allowed));
    assert!(
        db.authenticate_api_key_request(&key1, None, "/peer-id")
            .is_ok()
    );

    // A second login rotates the management key: the old one dies
    let (_, _, _, key2) = db
        .login_transactional(
            "login_tx_user",
            "TestPass123!",
            None,
            None,
            "login_tx_user_session",
        )
        .unwrap();
    assert!(matches!(
        db.authenticate_api_key_request(&key1, None, "/peer-id"),
        Err(DatabaseError::PermissionDenied(_))
    ));
    assert!(
        db.authenticate_api_key_request(&key2, None, "/peer-id")
            .is_ok()
    );

    // Wrong password: generic error and the attempt is counted
    let result = db.login_transactional(
        "login_tx_user",
        "WrongPass123!",
        None,
        None,
        "login_tx_user_session",
    );
    assert!(matches!(result, Err(DatabaseError::PermissionDenied(_)),));
    let after = db.get_user_by_id(user.id).unwrap();
    assert_eq!(after.failed_login_attempts, 1);
}

/// Defensive test: every migration file in `http/migrations/` must be
/// registered in `MIGRATIONS` and applied, so `PRAGMA user_version` after a
/// fresh boot matches the file count. Fails when someone adds a migration
/// file but forgets to register it, which would leave existing databases
/// silently behind.
#[test]
fn every_migration_file_is_registered_and_applied() {
    let (db, dirs) = create_test_db();
    drop(db);

    let conn =
        ave_actors::rusqlite::Connection::open(dirs.path().join("auth.db"))
            .expect("open auth.db");
    let version: u32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("read schema version");

    let migrations_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations");
    let file_count = std::fs::read_dir(migrations_dir)
        .expect("read migrations dir")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.path().extension().is_some_and(|ext| ext == "sql")
        })
        .count();

    assert_eq!(
        version as usize, file_count,
        "every migrations/*.sql file must be registered in MIGRATIONS and applied"
    );
}

/// The pinned Argon2id parameters must travel in the PHC string: if they are
/// ever loosened or re-coupled to the crate defaults, this test fails.
#[test]
fn password_hash_uses_pinned_argon2id_parameters() {
    let hash = ave_http::auth::crypto::hash_password("TestPass123!")
        .expect("hash password");
    assert!(
        hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "unexpected Argon2 parameters in PHC string: {hash}"
    );
}

/// `generate_uuid` must produce canonical UUIDs with the version-4 and
/// variant-1 bits set (the regression that motivated unifying the
/// generator).
#[test]
fn generate_uuid_produces_version4_variant1_ids() {
    for _ in 0..100 {
        let id = ave_http::auth::crypto::generate_uuid();
        let bytes = id.as_bytes();
        assert_eq!(id.len(), 36, "not a canonical UUID: {id}");
        assert_eq!(bytes[14], b'4', "missing v4 version nibble: {id}");
        assert!(
            matches!(bytes[19], b'8' | b'9' | b'a' | b'b'),
            "missing variant-1 nibble: {id}"
        );
    }
}

/// The bootstrap superadmin password must satisfy the stricter superadmin
/// policy (min 12 chars): a weak password fails startup fast with a clear
/// validation error instead of provisioning a weak admin account.
#[test(tokio::test)]
async fn superadmin_bootstrap_rejects_weak_password() {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut config = AuthConfig::default();
    config.enable = true;
    config.database_path = tmp_dir.path().to_path_buf();

    // "Short1!" meets every rule except the 12-char minimum.
    match AuthDatabase::new(config, "Short1!", None) {
        Err(DatabaseError::Validation(message)) => {
            assert!(
                message.contains("superadmin bootstrap password"),
                "unexpected error message: {message}"
            );
        }
        Err(other) => panic!("unexpected error kind: {other}"),
        Ok(_) => panic!("weak bootstrap password must be rejected"),
    }
}

/// Management (interactive) keys must always expire: an explicit TTL=0, an
/// oversized TTL or a zero system default are all clamped to the management
/// key limit. Service keys keep the explicit TTL=0 = never expires contract.
#[test(tokio::test)]
async fn management_keys_always_expire_within_the_limit() {
    let (db, _dirs) = create_test_db();
    let user = db
        .create_user("mgmt_ttl_user", "TestPass123!", None, None, Some(false))
        .unwrap();

    let max_ttl: i64 = 7 * 24 * 3600;

    // Explicit TTL=0 on a management key -> the limit applies.
    let (_, zero) = db
        .create_api_key(user.id, Some("mgmt_zero"), None, Some(0), true)
        .unwrap();
    assert_eq!(zero.expires_at, Some(zero.created_at + max_ttl));

    // Oversized TTL -> clamped to the limit.
    let (_, huge) = db
        .create_api_key(
            user.id,
            Some("mgmt_huge"),
            None,
            Some(i64::MAX / 2),
            true,
        )
        .unwrap();
    assert_eq!(huge.expires_at, Some(huge.created_at + max_ttl));

    // No TTL with a zero system default (create_test_db) -> the limit applies.
    let (_, defaulted) = db
        .create_api_key(user.id, Some("mgmt_default"), None, None, true)
        .unwrap();
    assert_eq!(defaulted.expires_at, Some(defaulted.created_at + max_ttl));

    // Service keys keep the explicit TTL=0 = never expires contract.
    let (_, service) = db
        .create_api_key(user.id, Some("svc_zero"), None, Some(0), false)
        .unwrap();
    assert!(service.expires_at.is_none());
}

/// Concurrent management key issuance (the login flow) must leave exactly
/// one active management key per user: the partial unique index from
/// migration 005 makes the invariant structural.
#[test(tokio::test)]
async fn concurrent_management_key_issuance_leaves_a_single_active_key() {
    let (db, _dirs) = create_test_db();
    let user = db
        .create_user("mgmt_race_user", "TestPass123!", None, None, Some(false))
        .unwrap();

    let workers = 5;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let db = db.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            db.login_transactional(
                "mgmt_race_user",
                "TestPass123!",
                None,
                None,
                "session",
            )
        }));
    }

    // Losers of the race may fail (unique index or busy); what must never
    // happen is two active management keys.
    let mut succeeded = 0;
    for handle in handles {
        if handle.join().unwrap().is_ok() {
            succeeded += 1;
        }
    }
    assert!(succeeded > 0, "at least one login must succeed");

    let keys = db.list_user_api_keys(user.id, false).unwrap();
    let active_management = keys.iter().filter(|k| k.is_management).count();
    assert_eq!(
        active_management, 1,
        "exactly one active management key must survive the race"
    );

    // The structural guard itself: the partial unique index from migration
    // 005 must exist. Without it the invariant above depends on transaction
    // timing alone.
    drop(db);
    let conn =
        ave_actors::rusqlite::Connection::open(_dirs.path().join("auth.db"))
            .expect("open auth.db");
    let index_exists: bool = conn
        .query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master
             WHERE type = 'index'
               AND name = 'idx_api_keys_one_active_management_key'",
            [],
            |row| row.get(0),
        )
        .expect("query sqlite_master");
    assert!(
        index_exists,
        "migration 005 must install the single-active-management-key index"
    );
}

/// Rotating an already-revoked key must be rejected: the source credential
/// no longer holds any quota to transfer, and minting successors from it
/// would fork quota state.
#[test(tokio::test)]
async fn test_rotate_revoked_key_is_rejected() {
    let (db, _dirs) = create_test_db();
    let user = db
        .create_user(
            "rot_revoked_user",
            "TestPass123!",
            None,
            None,
            Some(false),
        )
        .unwrap();

    let (_api_key, key_info) = db
        .create_api_key(user.id, Some("rot_revoked_key"), None, None, false)
        .unwrap();

    let rotate = |key_id: &str| {
        db.rotate_api_key_transactional(RotateApiKeyParams {
            key_id,
            name: Some("rot_revoked_next"),
            description: None,
            expires_in_seconds: None,
            revoked_by: Some(1),
            reason: Some("rotation"),
            audit: None,
            owner_check: None,
        })
    };

    rotate(&key_info.id).unwrap();

    let err =
        rotate(&key_info.id).expect_err("rotating a revoked key must fail");
    let message = err.to_string();
    assert!(
        message.contains("revoked"),
        "unexpected error for revoked rotation source: {message}"
    );
}

/// Rotation must return the current plan: the quota move lands after the
/// insert, so the response has to be reloaded instead of echoing the
/// pre-move snapshot (which reported a null plan).
#[test(tokio::test)]
async fn test_rotate_returns_transferred_plan() {
    let (db, _dirs) = create_test_db();
    let user = db
        .create_user("rot_plan_user", "TestPass123!", None, None, Some(false))
        .unwrap();

    let (_api_key, key_info) = db
        .create_api_key(user.id, Some("rot_plan_key"), None, None, false)
        .unwrap();
    db.create_usage_plan("rotation_current", "Rotation Current", None, 5)
        .unwrap();
    db.assign_api_key_plan(&key_info.id, Some("rotation_current"), Some(1))
        .unwrap();

    let (_new_api_key, new_key_info) = db
        .rotate_api_key_transactional(RotateApiKeyParams {
            key_id: &key_info.id,
            name: Some("rot_plan_next"),
            description: None,
            expires_in_seconds: None,
            revoked_by: Some(1),
            reason: Some("rotation"),
            audit: None,
            owner_check: None,
        })
        .unwrap();

    assert_eq!(
        new_key_info.plan_id.as_deref(),
        Some("rotation_current"),
        "rotated key info must carry the transferred plan"
    );
}

/// Oversized service TTLs are clamped to the service limit instead of
/// overflowing the expiry computation into an already-expired key.
#[test(tokio::test)]
async fn test_service_huge_ttl_clamped_to_limit() {
    let (db, _dirs) = create_test_db();
    let user = db
        .create_user("svc_huge_user", "TestPass123!", None, None, Some(false))
        .unwrap();

    let max_ttl: i64 = 10 * 365 * 24 * 3600;
    let (_, huge) = db
        .create_api_key(
            user.id,
            Some("svc_huge"),
            None,
            Some(i64::MAX / 2),
            false,
        )
        .unwrap();
    assert_eq!(
        huge.expires_at,
        Some(huge.created_at + max_ttl),
        "oversized service TTL must clamp to the service limit"
    );
}

/// Quota math at the representable boundary: plan plus extensions at the
/// cap must account exactly and consume without panicking.
#[test(tokio::test)]
async fn test_quota_boundary_math_no_overflow() {
    const MAX: i64 = 1_000_000_000_000_000;

    let (db, _dirs) = create_test_db();
    let user = db
        .create_user("quota_max_user", "TestPass123!", None, None, Some(false))
        .unwrap();

    let (api_key, key_info) = db
        .create_api_key(user.id, Some("quota_max_key"), None, None, false)
        .unwrap();
    db.create_usage_plan("max_plan", "Max plan", None, MAX)
        .unwrap();
    db.assign_api_key_plan(&key_info.id, Some("max_plan"), Some(1))
        .unwrap();
    db.add_quota_extension(&key_info.id, MAX, None, Some("top-up"), Some(1))
        .unwrap();

    let status = db.get_api_key_quota_status(&key_info.id, None).unwrap();
    assert_eq!(
        status.effective_limit,
        Some(MAX + MAX),
        "boundary plan plus extension must add up exactly"
    );

    db.authenticate_api_key_request(&api_key, None, "/peer-id")
        .unwrap();
    let status = db.get_api_key_quota_status(&key_info.id, None).unwrap();
    assert_eq!(status.used_events, 1);
    assert_eq!(status.effective_limit, Some(MAX + MAX));
}

#[test(tokio::test)]
async fn test_touch_last_used_batches_without_blocking() {
    let (db, _dirs) = create_test_db();
    let db = Arc::new(db);
    let user = db
        .create_user("touchbatch", "TestPass123!", None, None, Some(false))
        .unwrap();
    let (_api_key, key_info) = db
        .create_api_key(user.id, Some("touch"), None, None, false)
        .unwrap();

    // Bursts collapse to one write per key; the last IP wins.
    for _ in 0..50 {
        db.touch_api_key_last_used(&key_info.id, Some("10.0.0.1"));
    }
    db.touch_api_key_last_used(&key_info.id, Some("10.0.0.2"));

    let updated = poll_until(
        || db.get_api_key_info(&key_info.id).unwrap(),
        |k| k.last_used_at.is_some(),
    )
    .await;
    assert_eq!(updated.last_used_ip.as_deref(), Some("10.0.0.2"));
}

async fn poll_until<T, F>(mut get: impl FnMut() -> T, mut done: F) -> T
where
    F: FnMut(&T) -> bool,
{
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let value = get();
        if done(&value) || std::time::Instant::now() >= deadline {
            return value;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[test(tokio::test)]
async fn test_touch_storm_many_keys_without_blocking() {
    let (db, _dirs) = create_test_db();
    let db = Arc::new(db);
    let mut key_ids = Vec::new();
    for u in 0..8 {
        let user = db
            .create_user(
                &format!("touchstorm{u}"),
                "TestPass123!",
                None,
                None,
                Some(false),
            )
            .unwrap();
        for k in 0..10 {
            let (_api_key, key_info) = db
                .create_api_key(
                    user.id,
                    Some(&format!("storm{k}")),
                    None,
                    None,
                    false,
                )
                .unwrap();
            key_ids.push(key_info.id.clone());
        }
    }
    assert_eq!(key_ids.len(), 80);

    // Burst: 80 keys x 25 touches from concurrent tasks. try_send
    // never blocks, so the whole burst must finish far below the
    // 1 s flush interval even though SQLite writes are serialized.
    let start = std::time::Instant::now();
    let mut handles = Vec::new();
    for (i, key_id) in key_ids.iter().enumerate() {
        let db = Arc::clone(&db);
        let key_id = key_id.clone();
        handles.push(tokio::spawn(async move {
            for n in 0..25 {
                let ip = format!("10.1.{i}.{}", n % 4);
                db.touch_api_key_last_used(&key_id, Some(&ip));
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "touch burst must not block on SQLite: {:?}",
        start.elapsed()
    );

    // Every key flushes exactly once (deduped): poll until all 80
    // carry a timestamp, bounded so a lost batch fails loudly.
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let done = key_ids
            .iter()
            .filter(|id| {
                db.get_api_key_info(id)
                    .map(|k| k.last_used_at.is_some())
                    .unwrap_or(false)
            })
            .count();
        if done == key_ids.len() || std::time::Instant::now() >= deadline {
            assert_eq!(
                done,
                key_ids.len(),
                "all storm touches must flush (only {done}/80 did)"
            );
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Test BR-01: the password change must not hold the SQLite writer
/// across Argon2.
///
/// The change runs two Argon2id computations (verify current + hash
/// the new one). Both must happen outside any pooled connection; only
/// the short revalidating transaction may hold the writer.
///
/// The transaction-duration metrics make this observable without
/// threads or timing races: in a fresh database every setup
/// transaction costs at most one Argon2, so the change transaction
/// holding two is strictly the longest one on record — unless the
/// hashing moved outside, in which case the global max does not move
/// at all.
///
/// Expected: exactly one transaction runs for the change
/// (attribution) and `transaction_max_ms` is unchanged (plus a
/// sanity check that Argon2 really ran, ruling out degenerate fast
/// paths).
#[test(tokio::test)]
async fn test_change_password_does_not_hold_writer_during_argon2() {
    let (db, _dirs) = create_test_db();
    let changer = db
        .create_user("changer", "TestPass123!", None, None, Some(false))
        .unwrap();
    db.admin_reset_password(changer.id, "Current456!").unwrap();

    let before = db.metrics_snapshot();
    let start = std::time::Instant::now();
    db.change_password_with_credentials_transactional(
        "changer",
        "Current456!",
        "FinalPass789!",
        Some("127.0.0.1"),
        Some("test-agent"),
    )
    .unwrap();
    let wall = start.elapsed();
    let after = db.metrics_snapshot();

    // Sanity: the change really burned Argon2 time (two hashes).
    assert!(
        wall > std::time::Duration::from_millis(20),
        "change must cost Argon2 time, took {wall:?}"
    );
    // Attribution: exactly one transaction ran for the change.
    assert_eq!(
        after.transaction_count,
        before.transaction_count + 1,
        "exactly one transaction must cover the change"
    );
    // The writer was not held across Argon2: the change transaction
    // is a small fraction of the wall time (revalidation + writes
    // only). Holding both hashes inside would make it at least half
    // the wall time (and as much as all of it without precheck).
    let wall_ms = wall.as_secs_f64() * 1000.0;
    assert!(
        after.transaction_max_ms < wall_ms / 4.0,
        "transaction max {:?}ms must stay well below wall {:?}ms: writer held across Argon2",
        after.transaction_max_ms,
        wall_ms
    );

    // And the change itself took effect.
    let user = db.verify_credentials("changer", "FinalPass789!").unwrap();
    assert_eq!(user.username, "changer");
}

/// Concurrent system config updates must neither wedge nor lose the
/// publish order (BR22-12): the write lock serializes the whole
/// validate-persist-publish flow of both the plain and the audited
/// variant. Hammer both paths from several threads, then prove through
/// rate-limit behavior that the last confirmed value is applied.
#[test(tokio::test)]
async fn test_concurrent_system_config_updates_stay_consistent() {
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let tmp_dir = tempfile::tempdir().unwrap();
        let mut config = AuthConfig::default();
        config.enable = true;
        config.database_path = tmp_dir.path().to_path_buf();
        let db = AuthDatabase::new(config, "AdminPass123!", None).unwrap();
        let user = db
            .create_user("racecfg", "TestPass123!", None, None, Some(false))
            .unwrap();
        let (_, key_info) = db
            .create_api_key(user.id, Some("racecfg"), None, None, false)
            .unwrap();

        db.update_system_config("rate_limit_window_seconds", "60", Some(1))
            .unwrap();
        db.update_system_config("rate_limit_max_requests", "1", Some(1))
            .unwrap();

        let db = std::sync::Arc::new(db);
        let mut handles = Vec::new();
        for t in 0..8u32 {
            let db = db.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..200u32 {
                    let value = if (i + t) % 2 == 0 { "true" } else { "false" };
                    if (i + t) % 3 == 0 {
                        db.update_system_config(
                            "rate_limit_enable",
                            value,
                            None,
                        )
                        .unwrap();
                    } else {
                        db.update_system_config_transactional(
                            "rate_limit_enable",
                            value,
                            None,
                            Some(
                                ave_http::auth::database_audit::AuditLogParams {
                                    user_id: None,
                                    api_key_id: None,
                                    action_type: "test",
                                    endpoint: None,
                                    http_method: None,
                                    ip_address: None,
                                    user_agent: None,
                                    request_id: None,
                                    details: None,
                                    success: true,
                                    error_message: None,
                                },
                            ),
                        )
                        .unwrap();
                    }
                }
            }));
        }
        for handle in handles {
            handle.join().expect("worker finished");
        }

        // Publish path intact: a confirmed disable is applied.
        db.update_system_config("rate_limit_enable", "false", Some(1))
            .unwrap();
        assert!(
            db.check_rate_limit(
                Some(&key_info.id),
                Some("127.0.0.1"),
                Some("/race-cfg")
            )
            .unwrap()
        );
        // And a confirmed enable is applied too (first request passes,
        // the second hits the quota of 1).
        db.update_system_config("rate_limit_enable", "true", Some(1))
            .unwrap();
        assert!(
            db.check_rate_limit(
                Some(&key_info.id),
                Some("127.0.0.1"),
                Some("/race-cfg")
            )
            .unwrap()
        );
        assert!(
            db.check_rate_limit(
                Some(&key_info.id),
                Some("127.0.0.1"),
                Some("/race-cfg")
            )
            .is_err()
        );
    })
    .await
    .expect("concurrent config updates hung");
}
