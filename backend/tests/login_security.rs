//! Login policy through the production router, Redis and PostgreSQL.
mod support;

use axum::{body::Body, extract::ConnectInfo, http::Request, Router};
use chrono::Utc;
use http_body_util::BodyExt;
use secure_auth_service::api::routes::build_router;
use secure_auth_service::core::error::ServiceError;
use secure_auth_service::core::ports::{LoginProtection, UserRepository};
use secure_auth_service::domain::user::{User, UserRole};
use secure_auth_service::infra::repo::user_repo::PgUserRepository;
use secure_auth_service::infra::security::{hashing, login::LoginGuard, totp::TotpStore};
use secure_auth_service::{build_state, infra};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::net::{IpAddr, SocketAddr};
use tower::ServiceExt;
use uuid::Uuid;

async fn services() -> Option<(PgPool, redis::Client)> {
    let (Ok(db), Ok(cache)) = (
        std::env::var("TEST_DATABASE_URL"),
        std::env::var("TEST_REDIS_URL"),
    ) else {
        assert!(
            std::env::var_os("REQUIRE_INTEGRATION_TESTS").is_none(),
            "login tests require both services"
        );
        eprintln!("skipping login security without test services");
        return None;
    };
    let pool = infra::db::connect(&db, 5).await.unwrap();
    infra::db::run_migrations(&pool).await.unwrap();
    Some((pool, infra::cache::connect(&cache).unwrap()))
}

async fn account(pool: &PgPool, role: UserRole) -> User {
    let user = User::new(
        format!("{}@bank.example", Uuid::new_v4()),
        hashing::hash_password(support::DEFAULT_PASSWORD).unwrap(),
        role,
    );
    PgUserRepository::new(pool.clone())
        .create(&user)
        .await
        .unwrap()
}

fn current_code(seed: &str) -> String {
    use ring::hmac;
    let key = data_encoding::BASE32.decode(seed.as_bytes()).unwrap();
    let digest = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key),
        &(Utc::now().timestamp() / 30).to_be_bytes(),
    );
    let start = usize::from(digest.as_ref()[19] % 16);
    let number = digest.as_ref()[start..start + 4]
        .iter()
        .fold(0u32, |v, b| (v << 8) | u32::from(*b));
    format!("{:06}", (number & 0x7fff_ffff) % 1_000_000)
}

async fn login(router: &Router, email: &str, code: Option<&str>) -> (u16, Value) {
    let (status, body) = support::request(
        router,
        "POST",
        "/api/v1/auth/login",
        Some(json!({"email":email, "password":support::DEFAULT_PASSWORD, "totp":code})),
        None,
    )
    .await;
    (status.as_u16(), body)
}

#[tokio::test]
async fn setup_requires_an_active_admin_and_expires_until_confirmed() {
    let Some((pool, redis)) = services().await else {
        return;
    };
    let mut config = support::test_config(15);
    config.jwt_secret = Uuid::new_v4().to_string();
    let store = TotpStore::new(pool.clone(), &config.mfa_key);
    let router = build_router(build_state(config, pool.clone(), redis));
    let user = account(&pool, UserRole::User).await;
    assert!(store.provision(&user.email).await.is_err());
    assert_eq!(login(&router, &user.email, None).await.0, 200);

    let admin = account(&pool, UserRole::Admin).await;
    let (_, rejected) = support::request(
        &router,
        "POST",
        "/api/v1/auth/login",
        Some(json!({"email":admin.email, "password":"invalid"})),
        None,
    )
    .await;
    assert_eq!(rejected["error"], "invalid_credentials");
    assert_eq!(
        login(&router, &admin.email, None).await.1["error"],
        "mfa_setup_required"
    );
    let seed = store.provision(&admin.email).await.unwrap();
    assert!(store.provision(&admin.email).await.is_err());
    assert_eq!(
        login(&router, &admin.email, None).await.1["error"],
        "mfa_required"
    );
    assert_eq!(
        login(&router, &admin.email, Some("abc123")).await.1["error"],
        "invalid_credentials"
    );
    sqlx::query(
        "UPDATE admin_totp SET provisioned_at = now() - interval '11 minutes' WHERE user_id = $1",
    )
    .bind(admin.id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        login(&router, &admin.email, Some(&current_code(&seed)))
            .await
            .1["error"],
        "mfa_setup_required"
    );
    assert_ne!(store.provision(&admin.email).await.unwrap(), seed);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE user_id = $1")
        .bind(admin.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    let disabled = account(&pool, UserRole::Admin).await;
    sqlx::query("UPDATE users SET is_active = FALSE WHERE id = $1")
        .bind(disabled.id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(store.provision(&disabled.email).await.is_err());
}

#[tokio::test]
async fn concurrent_totp_opens_one_family_and_preserves_proof_on_rotation() {
    let Some((pool, redis)) = services().await else {
        return;
    };
    let mut config = support::test_config(15);
    config.jwt_secret = Uuid::new_v4().to_string();
    let store = TotpStore::new(pool.clone(), &config.mfa_key);
    let admin = account(&pool, UserRole::SuperAdmin).await;
    let signing_key = jsonwebtoken::EncodingKey::from_secret(config.jwt_secret.as_bytes());
    let state = build_state(config, pool.clone(), redis);
    let tokens = state.tokens.clone();
    let router = build_router(state);
    let seed = store.provision(&admin.email).await.unwrap();
    let code = current_code(&seed);
    let (a, b) = tokio::join!(
        login(&router, &admin.email, Some(&code)),
        login(&router, &admin.email, Some(&code))
    );
    let (good, bad) = if a.0 == 200 { (a, b) } else { (b, a) };
    assert_eq!(good.0, 200);
    assert_eq!(bad.0, 401);
    assert_eq!(bad.1["error"], "invalid_credentials");
    assert!(store.provision(&admin.email).await.is_err());
    assert_eq!(login(&router, &admin.email, None).await.0, 401);

    let mut refresh = support::refresh_token(&good.1);
    for _ in 0..2 {
        let (status, body) = support::request(
            &router,
            "POST",
            "/api/v1/auth/refresh",
            Some(json!({"refresh_token": refresh})),
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert!(
            tokens
                .verify_access_token(&support::access_token(&body))
                .unwrap()
                .mfa_verified
        );
        refresh = support::refresh_token(&body);
    }
    // Simulate an existing chain with the migration's default value.
    sqlx::query("UPDATE refresh_tokens SET mfa_verified = FALSE WHERE user_id = $1")
        .bind(admin.id)
        .execute(&pool)
        .await
        .unwrap();
    let (status, _) = support::request(
        &router,
        "POST",
        "/api/v1/auth/refresh",
        Some(json!({"refresh_token":refresh})),
        None,
    )
    .await;
    assert_eq!(status, 401);
    let (_, claims) = tokens
        .issue_access_token(admin.id, admin.role, 0, false)
        .unwrap();
    let mut legacy = serde_json::to_value(claims).unwrap();
    legacy.as_object_mut().unwrap().remove("mfa_verified");
    let legacy =
        jsonwebtoken::encode(&jsonwebtoken::Header::default(), &legacy, &signing_key).unwrap();
    let (status, body) = support::request(&router, "GET", "/api/v1/me", None, Some(&legacy)).await;
    assert_eq!(body["error"], "token_revoked");
    assert_eq!(status, 401);
}

#[tokio::test]
async fn login_budgets_are_shared_and_ignore_forwarding_headers() {
    let Some((pool, redis)) = services().await else {
        return;
    };
    let mut config = support::test_config(15);
    config.jwt_secret = Uuid::new_v4().to_string();
    let store = TotpStore::new(pool.clone(), &config.mfa_key);
    let guard = LoginGuard::new(redis.clone(), &config.jwt_secret, store);
    let router = build_router(build_state(config, pool, redis));
    let ip: IpAddr = "192.0.2.10".parse().unwrap();
    for n in 0..30 {
        guard
            .admit(&format!("user{n}@bank.example"), ip)
            .await
            .unwrap();
    }
    for _ in 0..5 {
        guard
            .admit("user@bank.example", "192.0.2.11".parse().unwrap())
            .await
            .unwrap();
    }
    for (address, email) in [
        ("192.0.2.10:80", "fresh@bank.example"),
        ("192.0.2.12:80", "USER@bank.example"),
    ] {
        let request = Request::post("/api/v1/auth/login")
            .extension(ConnectInfo(address.parse::<SocketAddr>().unwrap()))
            .header("content-type", "application/json")
            .header("x-forwarded-for", "203.0.113.7")
            .body(Body::from(
                json!({"email":email,"password":"unused"}).to_string(),
            ))
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), 429);
        let seconds: u64 = response.headers()["retry-after"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=60).contains(&seconds));
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
            "login_throttled"
        );
    }

    let ip = "192.0.2.13".parse().unwrap();
    let attempt = || guard.admit("race@bank.example", ip);
    let (a, b, c, d, e, f) = tokio::join!(
        attempt(),
        attempt(),
        attempt(),
        attempt(),
        attempt(),
        attempt()
    );
    let results = [a, b, c, d, e, f];
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(ServiceError::LoginThrottled(_))))
            .count(),
        1
    );
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 5);
}

#[tokio::test]
async fn unavailable_limiter_blocks_login_before_database_access() {
    let pool = PgPool::connect_lazy("postgres://unused").unwrap();
    let redis = infra::cache::connect("redis://127.0.0.1:1").unwrap();
    let router = build_router(build_state(support::test_config(15), pool, redis));
    let (status, body) = login(&router, "unavailable@bank.example", None).await;
    assert_eq!(status, 503);
    assert_eq!(body["error"], "login_unavailable");
}
