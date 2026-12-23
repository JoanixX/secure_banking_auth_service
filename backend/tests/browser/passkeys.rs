use super::*;

#[tokio::test]
#[ignore = "requires Python Playwright, Chromium, PostgreSQL and Redis"]
async fn virtual_authenticator() {
    let lab = Lab::new().await.expect("test services required");
    let user = lab.user(UserRole::User).await;
    drive_portal(&lab, &user, None, None).await;
    check_revocation(&lab, &user).await;
}

#[tokio::test]
#[ignore = "requires Python Playwright, Chromium, PostgreSQL and Redis"]
async fn virtual_authenticator_preserves_admin_totp() {
    let lab = Lab::new().await.expect("test services required");
    let user = lab.user(UserRole::Admin).await;
    let seed = TotpStore::new(lab.pool.clone(), &support::test_config(15).mfa_key)
        .provision(&user.email)
        .await
        .unwrap();
    let target = lab.user(UserRole::User).await;
    drive_portal(&lab, &user, Some(seed), Some(target.email)).await;
    let receipts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_audit WHERE actor_id=$1 AND subject_id=$2
         AND action='passkey.sessions_revoked' AND evidence_id IS NOT NULL",
    )
    .bind(user.id)
    .bind(target.id)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(receipts, 1);
    let sessions: Vec<bool> = sqlx::query_scalar(
        "SELECT r.mfa_verified FROM refresh_tokens r
         JOIN passkey_sign_ins s USING (family_id) WHERE r.user_id=$1",
    )
    .bind(user.id)
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(sessions, [true]);
}

async fn drive_portal(lab: &Lab, user: &User, seed: Option<String>, target: Option<String>) {
    let email = user.email.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let mut config = support::test_config(15);
    config.oidc_issuer.clone_from(&origin);
    config.jwt_secret = random_token();
    let cache = infra::cache::connect(&std::env::var("TEST_REDIS_URL").unwrap()).unwrap();
    let api = build_router(build_state(config, lab.pool.clone(), cache));
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            api.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap()
    });
    let status = tokio::task::spawn_blocking(move || {
        std::process::Command::new("python3")
            .arg("tests/browser/passkeys.py")
            .env("PORTAL_TEST_ORIGIN", origin)
            .env("PORTAL_TEST_EMAIL", email)
            .env("PORTAL_TEST_TARGET", target.unwrap_or_default())
            .env("PORTAL_TEST_SEED", seed.unwrap_or_default())
            .env("PORTAL_TEST_PASSWORD", support::DEFAULT_PASSWORD)
            .status()
            .unwrap()
    })
    .await
    .unwrap();
    server.abort();
    assert!(status.success());
}

async fn check_revocation(lab: &Lab, user: &User) {
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM security_audit WHERE subject_id=$1 AND actor_id=$1
         AND action LIKE 'passkey.%' ORDER BY sequence",
    )
    .bind(user.id)
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        ["passkey.registered", "passkey.signed_in", "passkey.revoked"]
    );
    let families: Vec<String> = sqlx::query_scalar(
        "SELECT r.revoked_reason FROM refresh_tokens r
         JOIN passkey_sign_ins s USING (family_id) WHERE r.user_id=$1",
    )
    .bind(user.id)
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(families, ["passkey_revoked"]);
    let stored: sqlx::types::Json<webauthn_rs::prelude::Passkey> = sqlx::query_scalar(
        "SELECT credential FROM passkeys WHERE user_id=$1 AND revoked_at IS NOT NULL",
    )
    .bind(user.id)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert!(!stored.cred_id().is_empty());
}

const START: &str = "/bff/passkeys/register/start";
const FINISH: &str = "/bff/passkeys/register/finish";

async fn submit(
    api: &Router,
    path: &str,
    cookie: &str,
    data: &Value,
    body: &Value,
    status: u16,
) -> Response {
    send(
        api,
        action(path, cookie, data).header("content-type", "application/json"),
        body.to_string(),
        status,
    )
    .await
}

fn registration() -> Value {
    json!({"label":"Personal device","proof":{"password":support::DEFAULT_PASSWORD}})
}

#[tokio::test]
async fn registrations_are_bound_to_one_session_and_consumed_across_replicas() {
    use redis::AsyncCommands;
    let Some(lab) = Lab::new().await else { return };
    let user = lab.user(UserRole::User).await;
    let first = login(&lab.api, &user, None).await;
    let second = login(&lab.replica, &user, None).await;
    let a = session(&lab.api, &first).await;
    let b = session(&lab.replica, &second).await;
    let input = registration();
    send(&lab.api, post(START).header("cookie", &first), "", 403).await;
    let begin = json_body(submit(&lab.api, START, &first, &a, &input, 200).await).await;
    assert_eq!(begin.as_object().unwrap().len(), 2);
    let options = &begin["publicKey"];
    assert_eq!(options["rp"]["id"], "localhost");
    assert_eq!(
        options["authenticatorSelection"]["userVerification"],
        "required"
    );
    assert_eq!(options["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(options["timeout"], 120000);
    let transaction = begin["transaction"].as_str().unwrap();
    let prefix = format!(
        "passkey:register:v1:{}:{}:{}:0:",
        digest(ORIGIN),
        user.id,
        a["current"].as_str().unwrap()
    );
    let key = format!("{prefix}{transaction}");
    let mut redis = infra::cache::connect(&std::env::var("TEST_REDIS_URL").unwrap())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let ttl: i64 = redis.ttl(&key).await.unwrap();
    assert!((1..=120).contains(&ttl));
    let invalid = json!({"transaction":transaction,"credential":{}});
    submit(&lab.replica, FINISH, &second, &b, &invalid, 400).await;
    submit(&lab.offline, FINISH, &first, &a, &invalid, 503).await;
    assert!(redis.exists::<_, bool>(&key).await.unwrap());
    submit(&lab.replica, FINISH, &first, &a, &invalid, 400).await;
    assert!(!redis.exists::<_, bool>(&key).await.unwrap());
    let fresh = json_body(submit(&lab.api, START, &first, &a, &input, 200).await).await;
    assert_ne!(options["challenge"], fresh["publicKey"]["challenge"]);
    let expired = fresh["transaction"].as_str().unwrap();
    assert!(redis
        .expire::<_, bool>(format!("{prefix}{expired}"), 0)
        .await
        .unwrap());
    submit(
        &lab.api,
        FINISH,
        &first,
        &a,
        &json!({"transaction":expired,"credential":{}}),
        400,
    )
    .await;
    let list = json_body(send(&lab.api, get("/bff/passkeys", &first), "", 200).await).await;
    assert_eq!(list["passkeys"], json!([]));
}

#[tokio::test]
async fn require_fresh_proof_even_for_an_authenticated_administrator() {
    let Some(lab) = Lab::new().await else { return };
    let admin = lab.user(UserRole::Admin).await;
    let seed = TotpStore::new(lab.pool.clone(), &support::test_config(15).mfa_key)
        .provision(&admin.email)
        .await
        .unwrap();
    let used = support::current_code(&seed);
    let cookie = login(&lab.api, &admin, Some(used.clone())).await;
    let data = session(&lab.api, &cookie).await;
    let mut input = registration();
    let missing = submit(&lab.api, START, &cookie, &data, &input, 401).await;
    assert_eq!(json_body(missing).await["error"], "mfa_required");
    input["proof"]["totp"] = json!(used);
    let replay = submit(&lab.replica, START, &cookie, &data, &input, 401).await;
    assert_eq!(json_body(replay).await["error"], "invalid_credentials");
    let path = format!("/bff/passkeys/{}/revoke", Uuid::new_v4());
    let missing = submit(
        &lab.api,
        &path,
        &cookie,
        &data,
        &registration()["proof"],
        401,
    )
    .await;
    assert_eq!(json_body(missing).await["error"], "mfa_required");
}

// Seed opaque records to exercise policy independently of the authenticator.
// The virtual device test above checks the complete credential encoding.
async fn seed(pool: &PgPool, user: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO passkeys(id,user_id,rp_id,credential_id,credential,label)
        VALUES($1,$2,'localhost',$3,'{}','Test key')",
    )
    .bind(id)
    .bind(user)
    .bind(Uuid::new_v4().as_bytes().as_slice())
    .execute(pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
async fn enforce_ownership_and_retire_credentials_on_incident_epoch_changes() {
    let Some(lab) = Lab::new().await else { return };
    let user = lab.user(UserRole::User).await;
    let other = lab.user(UserRole::User).await;
    let cookie = login(&lab.api, &user, None).await;
    let data = session(&lab.api, &cookie).await;
    let own = seed(&lab.pool, user.id).await;
    let foreign = seed(&lab.pool, other.id).await;
    let list = json_body(send(&lab.api, get("/bff/passkeys", &cookie), "", 200).await).await;
    let keys = list["passkeys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["id"], own.to_string());
    assert_eq!(keys[0].as_object().unwrap().len(), 3);
    let proof = &registration()["proof"];
    let path = format!("/bff/passkeys/{foreign}/revoke");
    submit(&lab.api, &path, &cookie, &data, proof, 404).await;
    let own_path = format!("/bff/passkeys/{own}/revoke");
    submit(
        &lab.api,
        &own_path,
        &cookie,
        &data,
        &json!({"password":"incorrect"}),
        401,
    )
    .await;
    let (left, right) = tokio::join!(
        submit_revocation(&lab.api, &own_path, &cookie, &data, proof),
        submit_revocation(&lab.replica, &own_path, &cookie, &data, proof)
    );
    assert!(matches!((left, right), (204, 404) | (404, 204)));
    let remaining = seed(&lab.pool, user.id).await;
    sqlx::query(
        "UPDATE users SET security_epoch=security_epoch+1,incident_blocked=true WHERE id=$1",
    )
    .bind(user.id)
    .execute(&lab.pool)
    .await
    .unwrap();
    let audit: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT evidence_id, actor_id FROM security_audit
         WHERE subject_id=$1 AND action='passkey.revoked' ORDER BY sequence",
    )
    .bind(user.id)
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(audit, vec![(own, Some(user.id)), (remaining, None)]);
    let untouched: bool = sqlx::query_scalar("SELECT revoked_at IS NULL FROM passkeys WHERE id=$1")
        .bind(foreign)
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert!(untouched);
    send(&lab.replica, get("/bff/passkeys", &cookie), "", 401).await;
}

async fn submit_revocation(
    api: &Router,
    path: &str,
    cookie: &str,
    data: &Value,
    proof: &Value,
) -> u16 {
    api.clone()
        .oneshot(
            action(path, cookie, data)
                .header("content-type", "application/json")
                .body(Body::from(proof.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn limit_active_keys_and_exclude_registered_credentials() {
    let Some(lab) = Lab::new().await else { return };
    let user = lab.user(UserRole::User).await;
    let cookie = login(&lab.api, &user, None).await;
    let data = session(&lab.api, &cookie).await;
    let mut input = registration();
    input["label"] = json!("   ");
    submit(&lab.api, START, &cookie, &data, &input, 400).await;
    input = registration();
    input["proof"]["password"] = json!("incorrect");
    submit(&lab.api, START, &cookie, &data, &input, 401).await;
    seed(&lab.pool, user.id).await;
    let begin =
        json_body(submit(&lab.api, START, &cookie, &data, &registration(), 200).await).await;
    assert_eq!(
        begin["publicKey"]["excludeCredentials"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    for _ in 1..8 {
        seed(&lab.pool, user.id).await;
    }
    submit(&lab.api, START, &cookie, &data, &registration(), 409).await;
}
