//! The end-to-end path a client takes, and the ways a malformed request is
//! turned away before it reaches the core.

mod support;

use axum::http::StatusCode;
use serde_json::json;
use support::{access_token, error_code, refresh_token, TestApp};

#[tokio::test]
async fn a_registered_user_can_sign_in_and_read_their_profile() {
    let app = TestApp::new();

    let created = app
        .register("casey@bank.example", "correct-horse-battery")
        .await;
    assert_eq!(created["email"], "casey@bank.example");
    assert_eq!(created["role"], "user");
    assert_eq!(created["is_active"], true);
    assert!(
        created.get("password_hash").is_none(),
        "a password hash must never appear in a response"
    );

    let tokens = app
        .login("casey@bank.example", "correct-horse-battery")
        .await;
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["expires_in"], 15 * 60);

    let (status, profile) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&tokens)))
        .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(profile["email"], "casey@bank.example");
    assert_eq!(profile["permissions"], json!(["profile:read"]));
}

#[tokio::test]
async fn addresses_differing_only_in_case_are_the_same_account() {
    let app = TestApp::new();
    app.register("Casey@Bank.Example", "correct-horse-battery")
        .await;

    let admin = app
        .signed_in_as(
            "issuer@bank.example",
            "issuer-password",
            secure_auth_service::domain::user::UserRole::Admin,
        )
        .await;
    let (status, body) = app
        .request(
            "POST",
            "/api/v1/admin/invitations",
            Some(json!({"email":"casey@bank.example","proof":{"password":"issuer-password","totp":"123456"}})),
            Some(&access_token(&admin)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error_code(&body), "email_already_registered");

    // And the original credentials still work through the folded address.
    app.login("casey@bank.example", "correct-horse-battery")
        .await;
}

#[tokio::test]
async fn a_protected_route_refuses_a_request_with_no_token() {
    let app = TestApp::new();

    let (status, body) = app.request("GET", "/api/v1/me", None, None).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "unauthenticated");
}

#[tokio::test]
async fn a_malformed_authorization_header_is_refused() {
    let app = TestApp::new();
    let tokens = app.signed_in().await;

    for header in [
        "just-the-token".to_string(),
        format!("Basic {}", access_token(&tokens)),
        "Bearer ".to_string(),
    ] {
        let status = app
            .request_with_raw_authorization("GET", "/api/v1/me", &header)
            .await;

        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "header {header:?} should not authenticate"
        );
    }
}

#[tokio::test]
async fn the_bearer_scheme_is_matched_case_insensitively() {
    let app = TestApp::new();
    let tokens = app.signed_in().await;

    let status = app
        .request_with_raw_authorization(
            "GET",
            "/api/v1/me",
            &format!("bearer {}", access_token(&tokens)),
        )
        .await;

    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn registration_enforces_its_declared_validation_rules() {
    let app = TestApp::new();

    let (status, body) = app
        .request(
            "POST",
            "/api/v1/auth/register",
            Some(json!({ "invitation_token": "a".repeat(64), "email": "not-an-address", "password": "long-enough-password" })),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error_code(&body), "validation_failed");
    assert!(body["message"].as_str().unwrap().contains("email"));

    let (status, body) = app
        .request(
            "POST",
            "/api/v1/auth/register",
            Some(json!({ "invitation_token": "a".repeat(64), "email": "casey@bank.example", "password": "short" })),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error_code(&body), "validation_failed");
    assert!(body["message"].as_str().unwrap().contains("password"));
}

#[tokio::test]
async fn a_wrong_password_and_an_unknown_address_are_reported_identically() {
    let app = TestApp::new();
    app.register("casey@bank.example", "correct-horse-battery")
        .await;

    let (wrong_password_status, wrong_password) = app
        .request(
            "POST",
            "/api/v1/auth/login",
            Some(json!({ "email": "casey@bank.example", "password": "not-the-password" })),
            None,
        )
        .await;

    let (unknown_status, unknown) = app
        .request(
            "POST",
            "/api/v1/auth/login",
            Some(json!({ "email": "nobody@bank.example", "password": "not-the-password" })),
            None,
        )
        .await;

    // Distinguishable answers here would let anyone test whether an address has
    // an account, so both paths return the same status and the same code.
    assert_eq!(wrong_password_status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&wrong_password), "invalid_credentials");
    assert_eq!(error_code(&unknown), "invalid_credentials");
}

#[tokio::test]
async fn a_refresh_returns_a_working_pair_and_retires_the_old_refresh_token() {
    let app = TestApp::new();
    let tokens = app.signed_in().await;

    let (status, rotated) = app
        .request(
            "POST",
            "/api/v1/auth/refresh",
            Some(json!({ "refresh_token": refresh_token(&tokens) })),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(refresh_token(&rotated), refresh_token(&tokens));

    let (status, _) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&rotated)))
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_health_endpoint_needs_no_token() {
    let app = TestApp::new();

    let (status, body) = app.request("GET", "/health", None, None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
}
