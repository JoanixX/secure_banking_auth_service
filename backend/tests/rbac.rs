//! Permission enforcement and the administrative flows behind it.

mod support;

use axum::http::StatusCode;
use secure_auth_service::domain::user::UserRole;
use serde_json::json;
use support::{access_token, error_code, refresh_token, TestApp, DEFAULT_EMAIL, DEFAULT_PASSWORD};
use uuid::Uuid;

fn proof() -> serde_json::Value {
    json!({"password":"administrator-password","totp":"123456"})
}

#[tokio::test]
async fn an_ordinary_user_cannot_reach_an_administrative_route() {
    let app = TestApp::new();
    let tokens = app.signed_in().await;

    let (status, body) = app
        .request(
            "GET",
            "/api/v1/admin/users",
            None,
            Some(&access_token(&tokens)),
        )
        .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&body), "permission_denied");
    assert!(
        body["message"].as_str().unwrap().contains("users:read"),
        "the response should name the permission that was missing"
    );
}

#[tokio::test]
async fn each_route_demands_its_own_permission() {
    let app = TestApp::new();

    // A moderator is granted users:read but not users:write, which is what
    // makes this a test of per-route granularity rather than of a single
    // admin-or-not flag.
    let moderator = app
        .signed_in_as("mo@bank.example", "moderator-password", UserRole::Moderator)
        .await;
    let subject = app
        .register("subject@bank.example", "subject-password")
        .await;
    let subject_id = subject["id"].as_str().unwrap();
    let token = access_token(&moderator);

    let (status, _) = app
        .request("GET", "/api/v1/admin/users", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::OK, "moderators hold users:read");

    let (status, body) = app
        .request(
            "PATCH",
            &format!("/api/v1/admin/users/{subject_id}/role"),
            Some(json!({ "role": "admin" })),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "moderators lack users:write");
    assert!(body["message"].as_str().unwrap().contains("users:write"));

    let (status, _) = app
        .request(
            "GET",
            &format!("/api/v1/admin/users/{subject_id}/sessions"),
            None,
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "moderators hold sessions:read");

    let (status, body) = app
        .request("GET", "/api/v1/admin/roles", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "moderators lack roles:read");
    assert!(body["message"].as_str().unwrap().contains("roles:read"));
}

#[tokio::test]
async fn a_permission_check_never_runs_before_authentication() {
    let app = TestApp::new();

    // No token at all on a permission-guarded route: the answer is 401, not
    // 403, because the caller has not been identified yet.
    let (status, body) = app.request("GET", "/api/v1/admin/users", None, None).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "unauthenticated");
}

#[tokio::test]
async fn an_unknown_path_is_a_404_rather_than_a_401() {
    let app = TestApp::new();

    // The guards are attached with `route_layer`, so they do not run for
    // requests that matched no route and cannot turn a typo into an auth error.
    let (status, _) = app
        .request("GET", "/api/v1/admin/nothing-here", None, None)
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_administrator_can_promote_a_user_and_the_new_role_takes_effect() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;
    let subject = app.register(DEFAULT_EMAIL, DEFAULT_PASSWORD).await;
    let subject_id = subject["id"].as_str().unwrap();

    let (status, updated) = app
        .request(
            "PATCH",
            &format!("/api/v1/admin/users/{subject_id}/role"),
            Some(json!({ "proof":proof(), "role": "moderator" })),
            Some(&access_token(&admin)),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["role"], "moderator");

    let promoted = app.login(DEFAULT_EMAIL, DEFAULT_PASSWORD).await;
    let (status, profile) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&promoted)))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        profile["permissions"],
        json!([
            "profile:read",
            "sessions:read",
            "sessions:revoke",
            "users:read"
        ])
    );
}

#[tokio::test]
async fn a_role_change_retires_the_tokens_that_still_claim_the_old_role() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;

    let elevated = app
        .signed_in_as(DEFAULT_EMAIL, DEFAULT_PASSWORD, UserRole::Moderator)
        .await;
    let subject_id = app
        .users_id_for(DEFAULT_EMAIL)
        .await
        .expect("the subject exists");

    let (status, _) = app
        .request(
            "GET",
            "/api/v1/admin/users",
            None,
            Some(&access_token(&elevated)),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = app
        .request(
            "PATCH",
            &format!("/api/v1/admin/users/{subject_id}/role"),
            Some(json!({ "proof":proof(), "role": "user" })),
            Some(&access_token(&admin)),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // The demoted user is holding a token whose claims still say `moderator`.
    // Without the per-user marker it would keep working until it expired, which
    // is precisely the window a demotion is meant to close.
    let (status, body) = app
        .request(
            "GET",
            "/api/v1/admin/users",
            None,
            Some(&access_token(&elevated)),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "token_revoked");
}

#[tokio::test]
async fn deactivating_an_account_ends_its_sessions_and_blocks_new_ones() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;
    let victim = app.signed_in().await;
    let subject_id = app.users_id_for(DEFAULT_EMAIL).await.unwrap();

    let (status, updated) = app
        .request(
            "PATCH",
            &format!("/api/v1/admin/users/{subject_id}/status"),
            Some(json!({ "proof":proof(), "is_active": false })),
            Some(&access_token(&admin)),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["is_active"], false);

    let (status, body) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&victim)))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "token_revoked");

    let (status, body) = app
        .request(
            "POST",
            "/api/v1/auth/login",
            Some(json!({ "email": DEFAULT_EMAIL, "password": DEFAULT_PASSWORD })),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&body), "account_deactivated");
}

#[tokio::test]
async fn an_administrator_can_revoke_another_users_sessions() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;
    let victim = app.signed_in().await;
    let subject_id = app.users_id_for(DEFAULT_EMAIL).await.unwrap();

    let (status, sessions) = app
        .request(
            "GET",
            &format!("/api/v1/admin/users/{subject_id}/sessions"),
            None,
            Some(&access_token(&admin)),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sessions.as_array().unwrap().len(), 1);
    assert_eq!(sessions[0]["status"], "active");
    assert!(
        sessions[0].get("token_hash").is_none(),
        "an operator is shown that a session exists, never how to present it"
    );

    let (status, _) = app
        .request(
            "POST",
            &format!("/api/v1/admin/users/{subject_id}/revoke-sessions"),
            Some(json!({"proof":proof()})),
            Some(&access_token(&admin)),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, body) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&victim)))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "token_revoked");

    let (status, body) = app
        .request(
            "POST",
            "/api/v1/auth/refresh",
            Some(json!({ "refresh_token": refresh_token(&victim) })),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "invalid_refresh_token");

    let (_, sessions) = app
        .request(
            "GET",
            &format!("/api/v1/admin/users/{subject_id}/sessions"),
            None,
            Some(&access_token(&admin)),
        )
        .await;
    assert_eq!(sessions[0]["status"], "revoked");
    assert_eq!(sessions[0]["revoked_reason"], "admin_revoked");
}

async fn reviewed_version(app: &TestApp, token: &str, role: &str) -> Uuid {
    let (status, policies) = app
        .request("GET", "/api/v1/admin/roles", None, Some(token))
        .await;
    assert_eq!(status, StatusCode::OK);
    let policy = policies
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["role"] == role)
        .unwrap();
    serde_json::from_value(policy["version"].clone()).unwrap()
}

#[tokio::test]
async fn editing_a_role_grant_changes_what_its_holders_may_do() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;
    let ordinary = app.signed_in().await;

    let (status, _) = app
        .request(
            "GET",
            "/api/v1/admin/users",
            None,
            Some(&access_token(&ordinary)),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let version = reviewed_version(&app, &access_token(&admin), "user").await;
    let (status, _) = app
        .request(
            "PUT",
            "/api/v1/admin/roles/user/permissions",
            Some(json!({ "proof":proof(), "expected_version": version, "permissions": ["profile:read", "users:read"] })),
            Some(&access_token(&admin)),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // The same token as before. Permissions are resolved per request rather
    // than baked into the token, so the grant applies without a new sign-in.
    let (status, _) = app
        .request(
            "GET",
            "/api/v1/admin/users",
            None,
            Some(&access_token(&ordinary)),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_admin_role_cannot_be_stripped_of_the_permission_that_edits_grants() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;

    let version = reviewed_version(&app, &access_token(&admin), "admin").await;
    let (status, body) = app
        .request(
            "PUT",
            "/api/v1/admin/roles/admin/permissions",
            Some(json!({ "proof":proof(), "expected_version": version, "permissions": ["profile:read"] })),
            Some(&access_token(&admin)),
        )
        .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error_code(&body), "validation_failed");

    let (status, _) = app
        .request(
            "GET",
            "/api/v1/admin/roles",
            None,
            Some(&access_token(&admin)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the grant table is still reachable");
}

#[tokio::test]
async fn an_unknown_permission_name_is_rejected_rather_than_ignored() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;

    let version = reviewed_version(&app, &access_token(&admin), "user").await;
    let (status, body) = app
        .request(
            "PUT",
            "/api/v1/admin/roles/user/permissions",
            Some(json!({ "proof":proof(), "expected_version": version, "permissions": ["profile:read", "users:delete"] })),
            Some(&access_token(&admin)),
        )
        .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error_code(&body), "validation_failed");
    assert!(body["message"].as_str().unwrap().contains("users:delete"));
}

#[tokio::test]
async fn an_administrator_cannot_change_their_own_role() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;
    let own_id = app.users_id_for("root@bank.example").await.unwrap();

    let (status, body) = app
        .request(
            "PATCH",
            &format!("/api/v1/admin/users/{own_id}/role"),
            Some(json!({ "proof":proof(), "role": "user" })),
            Some(&access_token(&admin)),
        )
        .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error_code(&body), "validation_failed");
}

#[tokio::test]
async fn an_administrative_route_reports_a_missing_user_as_not_found() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;

    let (status, body) = app
        .request(
            "GET",
            &format!("/api/v1/admin/users/{}", uuid::Uuid::new_v4()),
            None,
            Some(&access_token(&admin)),
        )
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(error_code(&body), "user_not_found");
}

#[tokio::test]
async fn a_malformed_path_or_query_uses_the_same_error_shape_as_everything_else() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;
    let token = access_token(&admin);

    // Axum's own Path and Query rejections answer with a plain-text body. These
    // are wrapped so the service has exactly one error shape rather than one
    // shape and an exception.
    let (status, body) = app
        .request("GET", "/api/v1/admin/users/not-a-uuid", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error_code(&body), "bad_request");

    let (status, body) = app
        .request("GET", "/api/v1/admin/users?limit=many", None, Some(&token))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error_code(&body), "bad_request");
}

#[tokio::test]
async fn an_out_of_range_page_size_is_clamped_rather_than_refused() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;

    let (status, users) = app
        .request(
            "GET",
            "/api/v1/admin/users?limit=100000&offset=-5",
            None,
            Some(&access_token(&admin)),
        )
        .await;

    assert_eq!(status, StatusCode::OK);
    assert!(users.as_array().unwrap().len() <= 100);
}

#[tokio::test]
async fn a_valid_bearer_alone_cannot_authorize_sensitive_writes() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "root@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;
    let token = access_token(&admin);
    let user = app.signed_in().await;
    let id = app.users_id_for(DEFAULT_EMAIL).await.unwrap();
    let base = format!("/api/v1/admin/users/{id}");
    for (method, path, change) in [
        ("PATCH", format!("{base}/role"), json!({"role":"moderator"})),
        (
            "PATCH",
            format!("{base}/status"),
            json!({"is_active":false}),
        ),
        ("POST", format!("{base}/revoke-sessions"), json!({})),
        (
            "PUT",
            "/api/v1/admin/roles/user/permissions".into(),
            json!({"expected_version":Uuid::new_v4(),"permissions":[]}),
        ),
    ] {
        let (status, _) = app.request(method, &path, Some(change), Some(&token)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    for invalid in [
        json!({"password":DEFAULT_PASSWORD,"totp":"123456"}),
        json!({"password":"administrator-password"}),
        json!({"password":"administrator-password","totp":"000000"}),
    ] {
        let (status, _) = app
            .request(
                "POST",
                &format!("{base}/revoke-sessions"),
                Some(json!({"proof":invalid})),
                Some(&token),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&user)))
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn policy_edits_require_a_well_formed_version_and_a_review_after_conflict() {
    let app = TestApp::new();
    let admin = app
        .signed_in_as(
            "editor@bank.example",
            "administrator-password",
            UserRole::Admin,
        )
        .await;
    let token = access_token(&admin);
    let path = "/api/v1/admin/roles/user/permissions";
    let initial = reviewed_version(&app, &token, "user").await;
    for change in [
        json!({"permissions":[], "proof":proof()}),
        json!({"permissions":[], "proof":proof(), "expected_version":null}),
        json!({"permissions":[], "proof":proof(), "expected_version":"invalid"}),
    ] {
        let (status, body) = app.request("PUT", path, Some(change), Some(&token)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error_code(&body), "bad_request");
    }
    assert_eq!(reviewed_version(&app, &token, "user").await, initial);
    let edit = |version: Uuid, grants: Vec<&str>| {
        Some(json!({
            "permissions":grants,"proof":proof(),"expected_version":version
        }))
    };
    let (status, _) = app
        .request("PUT", path, edit(initial, vec![]), Some(&token))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = app
        .request("PUT", path, edit(initial, vec!["users:read"]), Some(&token))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error_code(&body), "policy_conflict");
    let reviewed = reviewed_version(&app, &token, "user").await;
    assert_ne!(initial, reviewed);
    let (status, _) = app
        .request(
            "PUT",
            path,
            edit(reviewed, vec!["profile:read"]),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}
