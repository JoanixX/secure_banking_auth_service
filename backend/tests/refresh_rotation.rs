//! Refresh-token rotation and what happens when a token is presented twice.

mod support;

use axum::http::StatusCode;
use serde_json::json;
use support::{access_token, error_code, refresh_token, TestApp};

async fn rotate(app: &TestApp, token: &str) -> (StatusCode, serde_json::Value) {
    app.request(
        "POST",
        "/api/v1/auth/refresh",
        Some(json!({ "refresh_token": token })),
        None,
    )
    .await
}

#[tokio::test]
async fn every_refresh_issues_a_new_token_and_the_chain_keeps_working() {
    let app = TestApp::new();
    let mut current = refresh_token(&app.signed_in().await);
    let mut seen = vec![current.clone()];

    for _ in 0..3 {
        let (status, rotated) = rotate(&app, &current).await;
        assert_eq!(status, StatusCode::OK);

        current = refresh_token(&rotated);
        assert!(
            !seen.contains(&current),
            "each rotation must mint a value that has never been issued before"
        );
        seen.push(current.clone());
    }
}

#[tokio::test]
async fn presenting_a_refresh_token_twice_is_rejected_and_burns_the_whole_chain() {
    let app = TestApp::new();
    let original = refresh_token(&app.signed_in().await);

    // The legitimate holder rotates once. Their token is now spent.
    let (status, rotated) = rotate(&app, &original).await;
    assert_eq!(status, StatusCode::OK);
    let successor = refresh_token(&rotated);

    // Someone presents the spent token. Only a party that captured it earlier
    // can do this, so it is treated as theft rather than as a retry.
    let (status, body) = rotate(&app, &original).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "refresh_token_reuse_detected");

    // The service cannot tell the thief from the victim, so neither keeps the
    // session: the successor the legitimate holder is carrying dies too.
    let (status, body) = rotate(&app, &successor).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the successor must not survive its chain"
    );
    assert_eq!(error_code(&body), "invalid_refresh_token");

    // And the access token handed out alongside it stops being accepted.
    let (status, body) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&rotated)))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "token_revoked");
}

#[tokio::test]
async fn burning_one_chain_leaves_the_user_signed_in_on_other_devices() {
    let app = TestApp::new();

    // Two sign-ins, so two independent chains.
    let first_device = app.signed_in().await;
    let second_device = app
        .login(support::DEFAULT_EMAIL, support::DEFAULT_PASSWORD)
        .await;

    let stolen = refresh_token(&first_device);
    rotate(&app, &stolen).await;
    let (status, _) = rotate(&app, &stolen).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Reuse detection bumps the user's token version, which does retire the
    // access tokens the other device holds — but its refresh chain is
    // untouched, so it recovers without the user re-entering a password.
    let (status, recovered) = rotate(&app, &refresh_token(&second_device)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an unrelated chain must survive another chain being burned"
    );

    let (status, _) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&recovered)))
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_refresh_token_that_was_never_issued_is_rejected() {
    let app = TestApp::new();
    app.signed_in().await;

    let (status, body) = rotate(&app, &"0".repeat(64)).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "invalid_refresh_token");
}

#[tokio::test]
async fn an_access_token_is_not_accepted_as_a_refresh_token() {
    let app = TestApp::new();
    let tokens = app.signed_in().await;

    // The two token types are drawn from different spaces on purpose; a signed
    // JWT means nothing to the refresh lookup.
    let (status, body) = rotate(&app, &access_token(&tokens)).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "invalid_refresh_token");
}

#[tokio::test]
async fn a_revoked_chain_cannot_be_refreshed() {
    let app = TestApp::new();
    let tokens = app.signed_in().await;

    let (status, _) = app
        .request(
            "POST",
            "/api/v1/auth/logout",
            Some(json!({ "refresh_token": refresh_token(&tokens) })),
            Some(&access_token(&tokens)),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, body) = rotate(&app, &refresh_token(&tokens)).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&body), "invalid_refresh_token");
}
