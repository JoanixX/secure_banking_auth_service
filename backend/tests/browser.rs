//! Browser boundaries with real Postgres, Redis and two application instances.
#[path = "browser/passkeys.rs"]
mod passkeys;
#[path = "browser/passwordless.rs"]
mod passwordless;
mod support;

use axum::{
    body::{to_bytes, Body},
    http::{header, request::Builder, Request},
    response::Response,
    Router,
};
use secure_auth_service::{
    api::routes::build_router,
    build_state,
    core::ports::UserRepository,
    domain::{
        oidc::{digest, random_token},
        user::{User, UserRole},
    },
    infra::{
        self,
        repo::user_repo::PgUserRepository,
        security::{hashing, totp::TotpStore},
    },
};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "http://localhost:3000";

struct Lab {
    pool: PgPool,
    api: Router,
    replica: Router,
    offline: Router,
}

impl Lab {
    async fn new() -> Option<Self> {
        let (Ok(db), Ok(cache)) = (
            std::env::var("TEST_DATABASE_URL"),
            std::env::var("TEST_REDIS_URL"),
        ) else {
            assert!(std::env::var_os("REQUIRE_INTEGRATION_TESTS").is_none());
            eprintln!("skipping browser sessions without test services");
            return None;
        };
        let pool = infra::db::connect(&db, 6).await.unwrap();
        infra::db::run_migrations(&pool).await.unwrap();
        let mut config = support::test_config(15);
        config.jwt_secret = random_token();
        let router = |url: &str| {
            build_router(build_state(
                config.clone(),
                pool.clone(),
                infra::cache::connect(url).unwrap(),
            ))
        };
        Some(Self {
            api: router(&cache),
            replica: router(&cache),
            offline: router("redis://127.0.0.1:1"),
            pool,
        })
    }

    async fn user(&self, role: UserRole) -> User {
        let user = User::new(
            format!("browser-{}@bank.example", Uuid::new_v4()),
            hashing::hash_password(support::DEFAULT_PASSWORD).unwrap(),
            role,
        );
        PgUserRepository::new(self.pool.clone())
            .create(&user)
            .await
            .unwrap()
    }
}

async fn send(api: &Router, request: Builder, body: impl Into<Body>, status: u16) -> Response {
    let response = api
        .clone()
        .oneshot(request.body(body.into()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(!response
        .headers()
        .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    response
}

async fn json_body(response: Response) -> Value {
    let body = to_bytes(response.into_body(), 65536).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn post(path: &str) -> Builder {
    Request::post(path)
        .header("x-bff", "1")
        .header(header::ORIGIN, ORIGIN)
}

fn input(user: &User, totp: Option<String>) -> String {
    json!({"email":user.email,"password":support::DEFAULT_PASSWORD,"totp":totp}).to_string()
}

async fn login(api: &Router, user: &User, totp: Option<String>) -> String {
    let response = send(
        api,
        post("/bff/login")
            .header("content-type", "application/json")
            .header("user-agent", "Firefox/130 Linux"),
        input(user, totp),
        204,
    )
    .await;
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with("__Host-bank-session="));
    assert!(cookie.ends_with("; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=43200"));
    assert!(to_bytes(response.into_body(), 0).await.unwrap().is_empty());
    cookie.split(';').next().unwrap().into()
}

fn get(path: &str, cookie: &str) -> Builder {
    Request::get(path)
        .header("x-bff", "1")
        .header("cookie", cookie)
}

async fn session(api: &Router, cookie: &str) -> Value {
    json_body(send(api, get("/bff/session", cookie), "", 200).await).await
}

fn action(path: &str, cookie: &str, data: &Value) -> Builder {
    post(path)
        .header("cookie", cookie)
        .header("x-csrf-token", data["csrf"].as_str().unwrap())
}

#[tokio::test]
async fn require_same_origin_and_session_bound_csrf() {
    let Some(lab) = Lab::new().await else { return };
    let api = &lab.api;
    let page = send(api, Request::get("/account"), "", 200).await;
    assert!(page.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));
    let user = lab.user(UserRole::User).await;
    for request in [
        Request::post("/bff/login").header("x-bff", "1"),
        Request::post("/bff/login").header("origin", ORIGIN),
        Request::post("/bff/login")
            .header("x-bff", "1")
            .header("origin", "https://foreign.example"),
        post("/bff/login").header("origin", ORIGIN),
    ] {
        send(
            api,
            request.header("content-type", "application/json"),
            input(&user, None),
            403,
        )
        .await;
    }
    let cookie = login(api, &user, None).await;
    let data = session(api, &cookie).await;
    assert_eq!(data["profile"]["email"], user.email);
    assert_eq!(data["devices"][0]["device"], "Firefox on Linux");
    let raw = cookie.split_once('=').unwrap().1;
    for field in [
        raw,
        "password_hash",
        "access_token",
        "refresh_token",
        "sealed_pair",
        "handle_hash",
    ] {
        assert!(!data.to_string().contains(field));
    }
    let stored: String =
        sqlx::query_scalar("SELECT handle_hash FROM browser_sessions WHERE user_id=$1")
            .bind(user.id)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(stored, digest(raw));
    send(
        api,
        get("/bff/session", &cookie).header("authorization", "Bearer mixed"),
        "",
        403,
    )
    .await;
    send(
        api,
        get("/bff/session", &format!("{cookie}; {cookie}")),
        "",
        401,
    )
    .await;
    send(api, get("/bff/admin/users", &cookie), "", 403).await;
    send(api, post("/bff/logout").header("cookie", &cookie), "", 403).await;
    let second = login(api, &user, None).await;
    send(api, action("/bff/logout", &second, &data), "", 403).await;
    let response = send(api, action("/bff/logout", &cookie, &data), "", 204).await;
    assert!(response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .ends_with("Max-Age=0"));
    send(api, get("/bff/session", &cookie), "", 401).await;
    assert_eq!(
        session(api, &second).await["devices"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn rotate_once_across_replicas_and_fail_closed() {
    let Some(lab) = Lab::new().await else { return };
    let api = &lab.api;
    let user = lab.user(UserRole::User).await;
    let cookie = login(api, &user, None).await;
    let data = session(api, &cookie).await;
    send(&lab.offline, get("/bff/session", &cookie), "", 503).await;
    send(
        &lab.offline,
        post("/bff/login").header("content-type", "application/json"),
        input(&user, None),
        503,
    )
    .await;
    sqlx::query("UPDATE browser_sessions SET renew_at=now() WHERE user_id=$1")
        .bind(user.id)
        .execute(&lab.pool)
        .await
        .unwrap();
    let (a, b) = tokio::join!(session(api, &cookie), session(&lab.replica, &cookie));
    assert_eq!(a["current"], data["current"]);
    assert_eq!(b["csrf"], a["csrf"]);
    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*),count(used_at),count(revoked_at) FROM refresh_tokens WHERE user_id=$1",
    )
    .bind(user.id)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(counts, (2, 1, 0));
    sqlx::query("UPDATE browser_sessions SET sealed_pair=set_byte(sealed_pair,0,get_byte(sealed_pair,0)#1) WHERE user_id=$1").bind(user.id).execute(&lab.pool).await.unwrap();
    send(api, get("/bff/session", &cookie), "", 503).await;
}

#[tokio::test]
async fn restrict_device_revocation_and_enforce_both_deadlines() {
    let Some(lab) = Lab::new().await else { return };
    let api = &lab.api;
    let user = lab.user(UserRole::User).await;
    let first = login(api, &user, None).await;
    let second = login(api, &user, None).await;
    let foreign = login(api, &lab.user(UserRole::User).await, None).await;
    let data = session(api, &first).await;
    assert_eq!(data["devices"].as_array().unwrap().len(), 2);
    let id = data["current"].as_str().unwrap();
    let path = format!("/bff/sessions/{id}/revoke");
    send(api, action(&path, &first, &data), "", 400).await;
    send(
        api,
        action(&path, &foreign, &session(api, &foreign).await),
        "",
        404,
    )
    .await;
    send(
        api,
        action(&path, &second, &session(api, &second).await),
        "",
        204,
    )
    .await;
    send(&lab.replica, get("/bff/session", &first), "", 401).await;
    sqlx::query(
        "UPDATE browser_sessions SET last_seen=now()-interval '31 minutes' WHERE user_id=$1",
    )
    .bind(user.id)
    .execute(&lab.pool)
    .await
    .unwrap();
    send(api, get("/bff/session", &second), "", 401).await;
    let third = login(api, &user, None).await;
    sqlx::query("UPDATE browser_sessions SET expires_at=now() WHERE user_id=$1")
        .bind(user.id)
        .execute(&lab.pool)
        .await
        .unwrap();
    send(api, get("/bff/session", &third), "", 401).await;
    let fourth = login(api, &user, None).await;
    let fifth = login(api, &user, None).await;
    send(
        api,
        action("/bff/logout-all", &fourth, &session(api, &fourth).await),
        "",
        204,
    )
    .await;
    for cookie in [fourth, fifth] {
        send(api, get("/bff/session", &cookie), "", 401).await;
    }
    session(api, &foreign).await;
}

#[tokio::test]
async fn admin_mfa_at_login_cannot_replace_a_revocation_assertion() {
    let Some(lab) = Lab::new().await else { return };
    let api = &lab.api;
    let admin = lab.user(UserRole::Admin).await;
    let seed = TotpStore::new(lab.pool.clone(), &support::test_config(15).mfa_key)
        .provision(&admin.email)
        .await
        .unwrap();
    let response = send(
        api,
        post("/bff/login").header("content-type", "application/json"),
        input(&admin, None),
        401,
    )
    .await;
    assert_eq!(json_body(response).await["error"], "mfa_required");
    let cookie = login(api, &admin, Some(support::current_code(&seed))).await;
    let data = session(api, &cookie).await;
    send(
        api,
        get("/bff/admin/users?limit=5&offset=0", &cookie),
        "",
        200,
    )
    .await;
    let user = lab.user(UserRole::User).await;
    let target = login(api, &user, None).await;
    let path = format!("/bff/admin/users/{}/revoke-sessions", user.id);
    send(
        api,
        action(&path, &target, &session(api, &target).await),
        "",
        403,
    )
    .await;
    send(api, action(&path, &cookie, &data), "", 415).await;
    send(
        api,
        action(&path, &cookie, &data).header("content-type", "application/json"),
        "{}",
        422,
    )
    .await;
    session(&lab.replica, &target).await;
}

#[tokio::test]
async fn bind_step_up_to_one_session_target_and_operation() {
    use redis::AsyncCommands;
    let Some(lab) = Lab::new().await else { return };
    let actor = lab.user(UserRole::Moderator).await;
    let user = lab.user(UserRole::User).await;
    let root = lab.user(UserRole::SuperAdmin).await;
    let first = login(&lab.api, &actor, None).await;
    let second = login(&lab.api, &actor, None).await;
    let target = login(&lab.api, &user, None).await;
    let data = session(&lab.api, &first).await;
    let other = session(&lab.api, &second).await;
    let path = format!("/bff/admin/users/{}/revoke-sessions", user.id);
    let start = format!("{path}/start");
    for id in [actor.id, root.id] {
        send(
            &lab.api,
            action(
                &format!("/bff/admin/users/{id}/revoke-sessions/start"),
                &first,
                &data,
            ),
            "",
            403,
        )
        .await;
    }
    send(&lab.api, post(&start).header("cookie", &first), "", 403).await;
    send(&lab.offline, action(&start, &first, &data), "", 503).await;
    let options = json_body(send(&lab.api, action(&start, &first, &data), "", 200).await).await;
    assert_eq!(options["publicKey"]["userVerification"], "required");
    let transaction = options["transaction"].as_str().unwrap();
    let key = format!(
        "passkey:revoke-sessions:v1:{}:{}:{}:moderator:{}:{}:{transaction}",
        digest(ORIGIN),
        actor.id,
        data["current"].as_str().unwrap(),
        actor.security_epoch,
        user.id
    );
    let mut cache = infra::cache::connect(&std::env::var("TEST_REDIS_URL").unwrap())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let ttl: i64 = cache.ttl(&key).await.unwrap();
    assert!((1..=120).contains(&ttl));
    let body = json!({"transaction":transaction, "credential":{}}).to_string();
    let wrong = format!("/bff/admin/users/{}/revoke-sessions", Uuid::new_v4());
    let submit = |path: &str, cookie: &str, state: &Value| {
        action(path, cookie, state).header("content-type", "application/json")
    };
    for attempt in [
        submit(&wrong, &first, &data),
        submit(&path, &second, &other),
        post("/bff/passkeys/login/finish")
            .header("cookie", format!("__Host-bank-passkey={}", random_token()))
            .header("content-type", "application/json"),
    ] {
        send(&lab.replica, attempt, body.clone(), 401).await;
        assert!(cache.exists::<_, bool>(&key).await.unwrap());
    }
    send(&lab.replica, submit(&path, &first, &data), body, 401).await;
    assert!(!cache.exists::<_, bool>(&key).await.unwrap());
    session(&lab.api, &target).await;
}

#[tokio::test]
async fn moderator_needs_fresh_password_to_revoke_via_bearer_api() {
    use axum::http::StatusCode;
    let Some(lab) = Lab::new().await else { return };
    let actor = lab.user(UserRole::Moderator).await;
    let user = lab.user(UserRole::User).await;
    let target = login(&lab.api, &user, None).await;
    let (status, tokens) = support::request(
        &lab.api,
        "POST",
        "/api/v1/auth/login",
        Some(json!({"email":actor.email, "password":support::DEFAULT_PASSWORD})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = support::access_token(&tokens);
    let path = format!("/api/v1/admin/users/{}/revoke-sessions", user.id);
    for (password, expected) in [
        ("wrong-password", StatusCode::UNAUTHORIZED),
        (support::DEFAULT_PASSWORD, StatusCode::NO_CONTENT),
    ] {
        session(&lab.api, &target).await;
        let (status, _) = support::request(
            &lab.replica,
            "POST",
            &path,
            Some(json!({"proof":{"password":password}})),
            Some(&token),
        )
        .await;
        assert_eq!(status, expected);
    }
    send(&lab.api, get("/bff/session", &target), "", 401).await;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM browser_sessions WHERE user_id=$1")
        .bind(user.id)
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn handle_version_expiry_without_restoring_revoked_families() {
    use redis::AsyncCommands;
    let Some(lab) = Lab::new().await else { return };
    let user = lab.user(UserRole::User).await;
    let old = login(&lab.api, &user, None).await;
    let data = session(&lab.api, &old).await;
    send(&lab.api, action("/bff/logout-all", &old, &data), "", 204).await;
    let new = login(&lab.replica, &user, None).await;
    let mut redis = infra::cache::connect(&std::env::var("TEST_REDIS_URL").unwrap())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let key = format!("rev:user:{}", user.id);
    let expired: bool = redis.expire(&key, 0).await.unwrap();
    assert!(expired);
    send(&lab.api, get("/bff/session", &old), "", 401).await;
    session(&lab.api, &new).await;
    assert_eq!(redis.get::<_, i64>(&key).await.unwrap(), 1);
    let _: () = redis.set_ex(&key, 2, 60).await.unwrap();
    send(&lab.replica, get("/bff/session", &new), "", 401).await;
}

#[tokio::test]
#[ignore = "requires Python Playwright, Chromium, PostgreSQL and Redis"]
async fn invitation_demo_confirms_with_a_new_code_and_signs_out() {
    let lab = Lab::new().await.expect("test services required");
    let admin = lab.user(UserRole::Admin).await;
    let seed = TotpStore::new(lab.pool.clone(), &support::test_config(15).mfa_key)
        .provision(&admin.email)
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, lab.api.into_make_service())
            .await
            .unwrap()
    });
    let status = tokio::task::spawn_blocking(move || {
        std::process::Command::new("python3")
            .arg("-B")
            .arg("tests/browser/invitations.py")
            .env("INVITE_TEST_ORIGIN", origin)
            .env("INVITE_TEST_EMAIL", admin.email)
            .env("INVITE_TEST_PASSWORD", support::DEFAULT_PASSWORD)
            .env("INVITE_TEST_SEED", seed)
            .status()
            .unwrap()
    })
    .await
    .unwrap();
    server.abort();
    assert!(status.success());
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM security_audit WHERE evidence_id IN
         (SELECT id FROM invitations WHERE issued_by=$1) ORDER BY sequence",
    )
    .bind(admin.id)
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(events, ["invitation.issued", "invitation.redeemed"]);
}
