//! Exercise the actual background poller separately from tests that
//! deliberately leave undelivered events in the shared test database.
mod support;

use std::time::Duration;

use redis::AsyncCommands;
use secure_auth_service::{
    api::routes::build_router,
    build_state,
    core::ports::UserRepository,
    domain::{
        session::RevocationReason,
        user::{User, UserRole},
    },
    infra::{self, cache::revocation::RedisRevocationStore, repo::user_repo::PgUserRepository},
};
use support::{request, test_config};
use uuid::Uuid;

#[tokio::test]
async fn a_committed_revocation_survives_failed_delivery_restart_and_eviction() {
    let (Ok(db), Ok(url)) = (
        std::env::var("TEST_DATABASE_URL"),
        std::env::var("TEST_REDIS_URL"),
    ) else {
        assert!(std::env::var_os("REQUIRE_INTEGRATION_TESTS").is_none());
        return;
    };
    let pool = infra::db::connect(&db, 5).await.unwrap();
    infra::db::run_migrations(&pool).await.unwrap();
    let redis = infra::cache::connect(&url).unwrap();
    let mut conn = redis.get_multiplexed_async_connection().await.unwrap();
    let user = User::new(
        format!("{}@bank.example", Uuid::new_v4()),
        String::new(),
        UserRole::User,
    );
    PgUserRepository::new(pool.clone())
        .create(&user)
        .await
        .unwrap();

    let offline = build_state(
        test_config(15),
        pool.clone(),
        infra::cache::connect("redis://127.0.0.1:1").unwrap(),
    );
    let healthy = build_state(test_config(15), pool.clone(), redis.clone());
    let issue = |version| {
        healthy
            .tokens
            .issue_access_token(user.id, user.role, version, false)
            .unwrap()
            .0
    };
    let old = issue(0);
    let api = build_router(healthy.clone());
    let me = "/api/v1/me";
    assert_eq!(request(&api, "GET", me, None, Some(&old)).await.0, 200);
    assert!(
        request(&build_router(offline.clone()), "GET", me, None, Some(&old))
            .await
            .0
            .is_server_error()
    );

    // Inject the failure after authorization. No refresh rows exist.
    let started = tokio::time::Instant::now();
    offline
        .auth
        .logout_all(user.id, RevocationReason::LogoutAll)
        .await
        .unwrap();
    let pending: (i64, i64, bool) = sqlx::query_as(
        "SELECT version, attempts, next_attempt>created_at FROM revocation_outbox WHERE user_id=$1",
    )
    .bind(user.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pending, (1, 1, true));
    let key = format!("rev:user:{}", user.id);
    assert!(!conn.exists::<_, bool>(&key).await.unwrap());
    assert_eq!(request(&api, "GET", me, None, Some(&old)).await.0, 401);
    eprintln!(
        "Time to first denial including failed delivery: {:?}",
        started.elapsed()
    );

    // Restart with two pollers. Recovery must work without another login.
    for _ in 0..2 {
        RedisRevocationStore::new(redis.clone(), pool.clone()).start();
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let pending: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM revocation_outbox WHERE user_id=$1)",
            )
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .unwrap();
            if !pending {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("pollers recovered pending delivery");
    assert_eq!(conn.get::<_, i64>(&key).await.unwrap(), 1);
    eprintln!("Time to Redis recovery: {:?}", started.elapsed());

    let _: () = conn.del(&key).await.unwrap();
    assert_eq!(request(&api, "GET", me, None, Some(&old)).await.0, 401);
    assert_eq!(request(&api, "GET", me, None, Some(&issue(2))).await.0, 401);
    assert_eq!(request(&api, "GET", me, None, Some(&issue(1))).await.0, 200);
    assert_eq!(conn.get::<_, i64>(&key).await.unwrap(), 1);
    assert!(conn.ttl::<_, i64>(&key).await.unwrap() > 0);
}
