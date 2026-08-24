//! Withdrawing access that has already been granted: expiry, sign-out,
//! sign-out-everywhere, and a password change.

mod support;

use axum::http::StatusCode;
use serde_json::json;
use support::{access_token, error_code, refresh_token, TestApp, DEFAULT_EMAIL, DEFAULT_PASSWORD};

#[tokio::test]
async fn an_expired_access_token_is_refused() {
    // A negative lifetime mints a token whose `exp` is already in the past,
    // which exercises the expiry branch without a sleep in the test.
    let app = TestApp::with_access_ttl_minutes(-1);
    let tokens = app.signed_in().await;

    let (status, body) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&tokens)))
        .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "unauthenticated");
}

#[tokio::test]
async fn an_expired_refresh_token_cannot_be_exchanged() {
    let app = TestApp::new();
    let tokens = app.signed_in().await;

    // Age the stored record past its expiry rather than waiting seven days.
    app.expire_refresh_tokens().await;

    let (status, body) = app
        .request(
            "POST",
            "/api/v1/auth/refresh",
            Some(json!({ "refresh_token": refresh_token(&tokens) })),
            None,
        )
        .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "invalid_refresh_token");
}

#[tokio::test]
async fn signing_out_stops_the_access_token_immediately() {
    let app = TestApp::new();
    let tokens = app.signed_in().await;
    let token = access_token(&tokens);

    let (status, _) = app.request("GET", "/api/v1/me", None, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = app
        .request("POST", "/api/v1/auth/logout", Some(json!({})), Some(&token))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // The token is still perfectly well signed and has not expired. It is
    // refused because the service now says so, which is the whole point of
    // carrying a `jti`.
    let (status, body) = app.request("GET", "/api/v1/me", None, Some(&token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "token_revoked");
}

#[tokio::test]
async fn signing_out_everywhere_retires_tokens_from_every_device() {
    let app = TestApp::new();
    let first = app.signed_in().await;
    let second = app.login(DEFAULT_EMAIL, DEFAULT_PASSWORD).await;

    let (status, _) = app
        .request(
            "POST",
            "/api/v1/auth/logout-all",
            None,
            Some(&access_token(&first)),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    for tokens in [&first, &second] {
        let (status, body) = app
            .request("GET", "/api/v1/me", None, Some(&access_token(tokens)))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(error_code(&body), "token_revoked");

        let (status, body) = app
            .request(
                "POST",
                "/api/v1/auth/refresh",
                Some(json!({ "refresh_token": refresh_token(tokens) })),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(error_code(&body), "invalid_refresh_token");
    }
}

#[tokio::test]
async fn changing_a_password_invalidates_everything_issued_before_it() {
    let app = TestApp::new();
    let stolen = app.signed_in().await;

    // A second sign-in stands in for the attacker's session: they have working
    // tokens obtained with the old password.
    let attacker = app.login(DEFAULT_EMAIL, DEFAULT_PASSWORD).await;

    let (status, _) = app
        .request(
            "POST",
            "/api/v1/auth/change-password",
            Some(json!({
                "current_password": DEFAULT_PASSWORD,
                "new_password": "a-completely-new-password"
            })),
            Some(&access_token(&stolen)),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Changing a password is what a user does when they believe someone else
    // has their credentials, so it has to reach sessions that were opened with
    // those credentials.
    let (status, body) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&attacker)))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "token_revoked");

    let (status, body) = app
        .request(
            "POST",
            "/api/v1/auth/refresh",
            Some(json!({ "refresh_token": refresh_token(&attacker) })),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "invalid_refresh_token");

    // The old password no longer works, and the new one does.
    let (status, _) = app
        .request(
            "POST",
            "/api/v1/auth/login",
            Some(json!({ "email": DEFAULT_EMAIL, "password": DEFAULT_PASSWORD })),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    app.login(DEFAULT_EMAIL, "a-completely-new-password").await;
}

#[tokio::test]
async fn a_password_change_needs_the_current_password() {
    let app = TestApp::new();
    let tokens = app.signed_in().await;

    let (status, body) = app
        .request(
            "POST",
            "/api/v1/auth/change-password",
            Some(json!({
                "current_password": "not-the-current-password",
                "new_password": "a-completely-new-password"
            })),
            Some(&access_token(&tokens)),
        )
        .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "invalid_credentials");

    // The session survives a failed attempt.
    let (status, _) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&tokens)))
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_token_minted_for_another_audience_is_refused() {
    let app = TestApp::new();

    // Same signing key, same issuer, different audience: a peer service that
    // shares the secret still cannot mint credentials for this one.
    let foreign = app.foreign_token_for_audience("some-other-api");

    let (status, body) = app.request("GET", "/api/v1/me", None, Some(&foreign)).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "unauthenticated");
}
