//! Public enrollment and administrator authorization at the HTTP boundary.
mod support;

use axum::http::StatusCode;
use secure_auth_service::domain::user::UserRole;
use serde_json::{json, Value};
use support::{access_token, TestApp, DEFAULT_EMAIL, DEFAULT_PASSWORD};

const ISSUE: &str = "/api/v1/admin/invitations";
const REGISTER: &str = "/api/v1/auth/register";

async fn administrator(app: &TestApp) -> String {
    access_token(
        &app.signed_in_as("issuer@bank.example", DEFAULT_PASSWORD, UserRole::Admin)
            .await,
    )
}

fn proof() -> Value {
    json!({"password":DEFAULT_PASSWORD,"totp":"123456"})
}

async fn issue(app: &TestApp, token: &str) -> Value {
    let (status, body) = app
        .request(
            "POST",
            ISSUE,
            Some(json!({"email": DEFAULT_EMAIL, "proof":proof()})),
            Some(token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["invitation_token"].as_str().unwrap().len(), 64);
    assert!(body.get("token_hash").is_none());
    body
}

fn registration(invitation: &Value) -> Value {
    json!({"email": DEFAULT_EMAIL, "password": DEFAULT_PASSWORD, "invitation_token":invitation["invitation_token"]})
}

#[tokio::test]
async fn only_administrators_can_issue_or_cancel_invitations() {
    let app = TestApp::new();
    let admin = administrator(&app).await;
    let invitation = issue(&app, &admin).await;
    let revoke = format!("{ISSUE}/{}/revoke", invitation["id"].as_str().unwrap());
    let moderator = access_token(
        &app.signed_in_as("mod@bank.example", DEFAULT_PASSWORD, UserRole::Moderator)
            .await,
    );
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(moderator.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            app.request("POST", ISSUE, Some(json!({"email": DEFAULT_EMAIL})), token)
                .await
                .0,
            expected
        );
        assert_eq!(app.request("POST", &revoke, None, token).await.0, expected);
    }
    assert_eq!(
        app.request(
            "POST",
            &revoke,
            Some(json!({"proof": proof()})),
            Some(&admin)
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (status, body) = app
        .request("POST", REGISTER, Some(registration(&invitation)), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_invitation");
    assert!(app.users_id_for(DEFAULT_EMAIL).await.is_none());
}

#[tokio::test]
async fn enrollment_binds_the_address_rejects_privilege_fields_and_consumes_once() {
    let app = TestApp::new();
    let admin = administrator(&app).await;
    let old = issue(&app, &admin).await;
    let current = issue(&app, &admin).await;
    let revoke_old = format!("{ISSUE}/{}/revoke", old["id"].as_str().unwrap());
    assert_eq!(
        app.request(
            "POST",
            &revoke_old,
            Some(json!({"proof": proof()})),
            Some(&admin)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let mut wrong = registration(&current);
    wrong["email"] = json!("other@bank.example");
    let mut privileged = registration(&current);
    privileged["role"] = json!("admin");
    for payload in [
        json!({"email": DEFAULT_EMAIL,"password": DEFAULT_PASSWORD}),
        privileged,
        wrong,
        registration(&old),
    ] {
        assert_eq!(
            app.request("POST", REGISTER, Some(payload), None).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let mut valid = registration(&current);
    valid["email"] = json!(DEFAULT_EMAIL.to_uppercase());
    let (status, user) = app.request("POST", REGISTER, Some(valid), None).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(user["role"], "user");
    assert_eq!(user["email"], DEFAULT_EMAIL);
    assert!(user.get("invitation_token").is_none());
    let (status, body) = app
        .request("POST", REGISTER, Some(registration(&current)), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_invitation");
    let (status, body) = app
        .request(
            "POST",
            ISSUE,
            Some(json!({"email": DEFAULT_EMAIL, "proof":proof()})),
            Some(&admin),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "email_already_registered");
    app.login(DEFAULT_EMAIL, DEFAULT_PASSWORD).await;
}

#[tokio::test]
async fn bootstrap_creates_an_admin_once_and_never_promotes_an_existing_user() {
    use secure_auth_service::bootstrap_admin;

    let app = TestApp::new();
    let mut config = support::test_config(15);
    config.bootstrap_admin_email = Some("first@bank.example".into());
    config.bootstrap_admin_password = Some(DEFAULT_PASSWORD.into());
    bootstrap_admin(&app.state, &config).await.unwrap();
    config.bootstrap_admin_password = Some("different-password".into());
    bootstrap_admin(&app.state, &config).await.unwrap();
    let admin = app.login("first@bank.example", DEFAULT_PASSWORD).await;
    let invitation = issue(&app, &access_token(&admin)).await;
    assert_eq!(
        app.request("POST", REGISTER, Some(registration(&invitation)), None)
            .await
            .0,
        StatusCode::CREATED
    );

    config.bootstrap_admin_email = Some(DEFAULT_EMAIL.into());
    bootstrap_admin(&app.state, &config).await.unwrap();
    let user = app.login(DEFAULT_EMAIL, DEFAULT_PASSWORD).await;
    let (status, profile) = app
        .request("GET", "/api/v1/me", None, Some(&access_token(&user)))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(profile["role"], "user");
}

#[tokio::test]
async fn missing_or_rejected_proof_cannot_replace_or_revoke_an_invitation() {
    let app = TestApp::new();
    let admin = administrator(&app).await;
    let invitation = issue(&app, &admin).await;
    let revoke = format!("{ISSUE}/{}/revoke", invitation["id"].as_str().unwrap());
    for (path, mut body) in [
        (ISSUE, json!({"email": DEFAULT_EMAIL})),
        (revoke.as_str(), json!({})),
    ] {
        let send = |value| app.request("POST", path, Some(value), Some(&admin));
        assert_eq!(send(body.clone()).await.0, StatusCode::BAD_REQUEST);
        body["proof"] = json!({"password":"rejected-secret","totp":"123456"});
        let (status, error) = send(body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!error.to_string().contains("rejected-secret"));
        body["proof"] = json!({"password":DEFAULT_PASSWORD});
        assert_eq!(send(body.clone()).await.0, StatusCode::UNAUTHORIZED);
        body["proof"] = proof();
        body["proof"]["actor_id"] = json!("untrusted-id");
        let (status, error) = send(body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!error.to_string().contains("untrusted-id"));
    }
    assert_eq!(
        app.request("POST", REGISTER, Some(registration(&invitation)), None)
            .await
            .0,
        StatusCode::CREATED
    );
}
