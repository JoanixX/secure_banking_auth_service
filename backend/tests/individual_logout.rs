//! First-party logout across independent routers sharing PostgreSQL and Redis.
mod support;

use chrono::{Duration, Utc};
use redis::AsyncCommands;
use secure_auth_service::{
    api::{routes::build_router, state::AppState},
    build_state,
    core::{
        error::ServiceError,
        ports::{RefreshTokenRepository, UserRepository},
    },
    domain::user::{User, UserRole},
    infra::{
        self,
        repo::{refresh_token_repo::PgRefreshTokenRepository, user_repo::PgUserRepository},
        security::token::Claims,
    },
};
use serde_json::json;
use sqlx::PgPool;
use support::{request, test_config};
use uuid::Uuid;

struct Lab {
    pool: PgPool,
    redis: redis::Client,
    state: AppState,
    user: User,
}

impl Lab {
    async fn new() -> Option<Self> {
        let (Ok(db), Ok(url)) = (
            std::env::var("TEST_DATABASE_URL"),
            std::env::var("TEST_REDIS_URL"),
        ) else {
            assert!(std::env::var_os("REQUIRE_INTEGRATION_TESTS").is_none());
            return None;
        };
        let pool = infra::db::connect(&db, 4).await.unwrap();
        infra::db::run_migrations(&pool).await.unwrap();
        let redis = infra::cache::connect(&url).unwrap();
        let state = build_state(test_config(15), pool.clone(), redis.clone());
        let user = PgUserRepository::new(pool.clone())
            .create(&User::new(
                format!("{}@bank.example", Uuid::new_v4()),
                String::new(),
                UserRole::User,
            ))
            .await
            .unwrap();
        Some(Self {
            pool,
            redis,
            state,
            user,
        })
    }

    fn issue(&self) -> (String, Claims) {
        self.state
            .tokens
            .issue_access_token(self.user.id, self.user.role, 0, false)
            .unwrap()
    }

    async fn audit_count(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM security_audit
            WHERE subject_id=$1 AND actor_id=$1 AND action='access.logout'",
        )
        .bind(self.user.id)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn family(&self, owner: Uuid) -> String {
        let token = self.state.tokens.issue_refresh_token();
        sqlx::query(
            "INSERT INTO refresh_tokens
            (id,user_id,family_id,token_hash,issued_at,expires_at)
            VALUES(gen_random_uuid(),$1,gen_random_uuid(),$2,now(),now()+interval '1 day')",
        )
        .bind(owner)
        .bind(token.hash)
        .execute(&self.pool)
        .await
        .unwrap();
        token.raw
    }
}

#[tokio::test]
async fn eviction_cannot_restore_a_bearer_or_sign_out_another_device() {
    let Some(lab) = Lab::new().await else { return };
    let api = build_router(lab.state.clone());
    let (access, claims) = lab.issue();
    let (other, _) = lab.issue();
    let refresh = lab.family(lab.user.id).await;
    let path = "/api/v1/auth/logout";
    assert_eq!(
        request(&api, "POST", path, Some(json!({})), Some(&access))
            .await
            .0,
        204
    );
    let mut redis = lab.redis.get_multiplexed_async_connection().await.unwrap();
    let key = format!("revoked:jti:{}", claims.jti);
    let expiry: i64 = redis::cmd("EXPIRETIME")
        .arg(&key)
        .query_async(&mut redis)
        .await
        .unwrap();
    assert_eq!(expiry, claims.exp);
    let _: () = redis.del(&key).await.unwrap();

    let replica = build_router(build_state(
        test_config(15),
        lab.pool.clone(),
        lab.redis.clone(),
    ));
    let (status, body) = request(&replica, "GET", "/api/v1/me", None, Some(&access)).await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "token_revoked");
    assert_eq!(
        request(&replica, "POST", path, Some(json!({})), Some(&access))
            .await
            .0,
        401
    );
    assert_eq!(lab.audit_count().await, 1);
    assert_eq!(
        request(&replica, "GET", "/api/v1/me", None, Some(&other))
            .await
            .0,
        200
    );
    assert!(lab.state.auth.refresh(&refresh).await.is_ok());
}

#[tokio::test]
async fn a_failed_cache_write_cannot_undo_logout_or_reopen_a_rotated_family() {
    let Some(lab) = Lab::new().await else { return };
    let old = lab.family(lab.user.id).await;
    let rotated = lab.state.auth.refresh(&old).await.unwrap();
    let claims = lab
        .state
        .tokens
        .verify_access_token(&rotated.access_token)
        .unwrap();
    // Simulate Redis going away between request authorization and publication.
    let offline = build_state(
        test_config(15),
        lab.pool.clone(),
        infra::cache::connect("redis://127.0.0.1:1").unwrap(),
    );
    offline.auth.logout(&claims, Some(&old)).await.unwrap();
    assert!(!lab
        .state
        .revocations
        .has_cached_denial(claims.jti)
        .await
        .unwrap());
    assert!(matches!(
        lab.state.auth.check_session(lab.user.id, &claims).await,
        Err(ServiceError::TokenRevoked)
    ));
    assert!(matches!(
        lab.state.auth.refresh(&rotated.refresh_token).await,
        Err(ServiceError::InvalidRefreshToken)
    ));
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_audit
        WHERE subject_id=$1 AND action='revoked.logout'",
    )
    .bind(lab.user.id)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(events, 1);
    assert_eq!(lab.audit_count().await, 1);
}

#[tokio::test]
async fn concurrent_logout_records_one_decision_and_ignores_foreign_families() {
    let Some(lab) = Lab::new().await else { return };
    let foreign = PgUserRepository::new(lab.pool.clone())
        .create(&User::new(
            format!("{}@bank.example", Uuid::new_v4()),
            String::new(),
            UserRole::User,
        ))
        .await
        .unwrap();
    let raw = lab.family(foreign.id).await;
    let (_, claims) = lab.issue();
    let logout = || lab.state.auth.logout(&claims, Some(&raw));
    let (a, b) = tokio::join!(logout(), logout());
    assert!(matches!(
        (a, b),
        (Ok(()), Err(ServiceError::TokenRevoked)) | (Err(ServiceError::TokenRevoked), Ok(()))
    ));
    assert_eq!(lab.audit_count().await, 1);
    assert!(lab.state.auth.refresh(&raw).await.is_ok());
}

#[tokio::test]
async fn a_family_write_error_rolls_back_the_audit_and_bearer_denial() {
    let Some(lab) = Lab::new().await else { return };
    // Shadow the family table on one private connection to fail the last
    // statement without changing the shared test schema.
    let pool = infra::db::connect(&std::env::var("TEST_DATABASE_URL").unwrap(), 1)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TEMP TABLE refresh_tokens (
        LIKE public.refresh_tokens INCLUDING DEFAULTS, CHECK (revoked_at IS NULL))",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO refresh_tokens (id,user_id,family_id,token_hash,issued_at,expires_at)
        VALUES (gen_random_uuid(),$1,gen_random_uuid(),'fixture',now(),now()+interval '1 day')",
    )
    .bind(lab.user.id)
    .execute(&pool)
    .await
    .unwrap();
    let (_, claims) = lab.issue();
    let ledger = PgRefreshTokenRepository::new(pool);
    let failure = ledger
        .logout(
            lab.user.id,
            claims.jti,
            claims.expires_at().unwrap(),
            Some("fixture"),
        )
        .await
        .unwrap_err();
    assert!(matches!(failure, ServiceError::Internal(_)));
    assert_eq!(lab.audit_count().await, 0);
    lab.state
        .auth
        .check_session(lab.user.id, &claims)
        .await
        .unwrap();
}

#[tokio::test]
async fn cleanup_is_bounded_and_preserves_live_and_recent_denials() {
    let Some(lab) = Lab::new().await else { return };
    let pool = infra::db::connect(&std::env::var("TEST_DATABASE_URL").unwrap(), 1)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TEMP TABLE revoked_access_tokens (LIKE public.revoked_access_tokens INCLUDING ALL)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO revoked_access_tokens
        SELECT gen_random_uuid(),now()-interval '2 hours' FROM generate_series(1,501)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let jti = Uuid::new_v4();
    let ledger = PgRefreshTokenRepository::new(pool.clone());
    assert!(matches!(
        ledger
            .logout(lab.user.id, jti, Utc::now() - Duration::seconds(10), None)
            .await,
        Err(ServiceError::TokenRevoked)
    ));
    sqlx::query("INSERT INTO revoked_access_tokens VALUES
        (gen_random_uuid(),now()-interval '2 seconds'),(gen_random_uuid(),now()+interval '2 minutes')")
        .execute(&pool).await.unwrap();
    assert_eq!(ledger.prune_denials().await.unwrap(), 500);
    assert_eq!(ledger.prune_denials().await.unwrap(), 1);
    assert_eq!(ledger.prune_denials().await.unwrap(), 0);
    let retained: i64 = sqlx::query_scalar("SELECT count(*) FROM revoked_access_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(retained, 2);
}

#[tokio::test]
async fn the_browser_cannot_renew_a_durably_denied_internal_pair() {
    let Some(lab) = Lab::new().await else { return };
    let state = &lab.state;
    let handle = state
        .browser
        .start(&state.tokens, &lab.user, "test")
        .await
        .unwrap();
    let resume = || {
        state
            .browser
            .resume(&state.tokens, state.revocations.as_ref(), &handle)
    };
    let active = resume().await.unwrap().unwrap();
    let claims = state.tokens.verify_access_token(&active.access).unwrap();
    PgRefreshTokenRepository::new(lab.pool.clone())
        .logout(lab.user.id, claims.jti, claims.expires_at().unwrap(), None)
        .await
        .unwrap();
    sqlx::query("UPDATE browser_sessions SET renew_at=now() WHERE id=$1")
        .bind(active.id)
        .execute(&lab.pool)
        .await
        .unwrap();
    assert!(resume().await.unwrap().is_none());
}

#[tokio::test]
async fn rotation_racing_with_logout_leaves_no_renewable_successor() {
    let Some(lab) = Lab::new().await else { return };
    let ledger = PgRefreshTokenRepository::new(lab.pool.clone());
    let raw = lab.family(lab.user.id).await;
    let original = ledger
        .list_for_user(lab.user.id)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let mut successor = original.clone();
    successor.id = Uuid::new_v4();
    successor.token_hash = lab.state.tokens.issue_refresh_token().hash;
    let (_, claims) = lab.issue();
    let (rotated, closed) = tokio::join!(
        ledger.rotate(original.id, &successor),
        lab.state.auth.logout(&claims, Some(&raw)),
    );
    closed.unwrap();
    let records = ledger.list_for_user(lab.user.id).await.unwrap();
    assert_eq!(records.len(), 1 + usize::from(rotated.unwrap()));
    assert!(records
        .iter()
        .all(|r| r.revoked_reason.as_deref() == Some("logout")));
    assert_eq!(lab.audit_count().await, 1);
}
