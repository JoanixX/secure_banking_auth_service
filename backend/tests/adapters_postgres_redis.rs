//! Adapter tests against real Postgres and Redis.
//!
//! Everything else in `tests/` drives the router with in-memory doubles, which
//! proves the security rules but says nothing about whether the SQL is right or
//! whether Redis expiry behaves as assumed. These tests cover exactly that gap,
//! so they need the services running:
//!
//! ```text
//! docker compose up -d db redis
//! TEST_DATABASE_URL=postgres://auth:auth@localhost:5432/auth \
//! TEST_REDIS_URL=redis://localhost:6379 cargo test
//! ```
//!
//! Without those variables each test prints a notice and returns. Set
//! `REQUIRE_INTEGRATION_TESTS=1` — as continuous integration does — to turn a
//! missing service into a failure instead, so the suite cannot quietly go green
//! because nothing ran.
//!
//! The Redis tests are gated on `TEST_REDIS_URL` alone, since nothing they
//! touch involves Postgres. Requiring both would make them unrunnable in a
//! setting where only one service is available.

mod support;

use std::sync::Arc;

use chrono::{Duration, Utc};
use secure_auth_service::core::error::ServiceError;
use secure_auth_service::core::ports::{
    PermissionResolver, RefreshTokenRepository, RevocationStore, UserRepository,
};
use secure_auth_service::domain::permission::Permission;
use secure_auth_service::domain::session::{RefreshTokenRecord, RevocationReason};
use secure_auth_service::domain::user::{User, UserRole};
use secure_auth_service::infra;
use secure_auth_service::infra::cache::revocation::RedisRevocationStore;
use secure_auth_service::infra::repo::permission_repo::CachedPermissionResolver;
use secure_auth_service::infra::repo::refresh_token_repo::PgRefreshTokenRepository;
use secure_auth_service::infra::repo::user_repo::PgUserRepository;
use sqlx::PgPool;
use uuid::Uuid;

/// Read a service URL, or explain why the test is not running.
///
/// A missing variable is a skip by default and a failure when
/// `REQUIRE_INTEGRATION_TESTS` is set, so continuous integration cannot report
/// success for tests that never executed.
fn service_url(variable: &str) -> Option<String> {
    match std::env::var(variable) {
        Ok(url) => Some(url),
        Err(_) => {
            assert!(
                std::env::var("REQUIRE_INTEGRATION_TESTS").is_err(),
                "REQUIRE_INTEGRATION_TESTS is set but {variable} is missing"
            );
            eprintln!("skipping: set {variable} to run this test");
            None
        }
    }
}

/// Connect to Postgres and apply the migrations.
async fn postgres() -> Option<PgPool> {
    let pool = infra::db::connect(&service_url("TEST_DATABASE_URL")?, 5)
        .await
        .expect("Postgres is reachable");
    infra::db::run_migrations(&pool)
        .await
        .expect("migrations apply");

    Some(pool)
}

/// Connect to Redis and prove it answers.
async fn redis_client() -> Option<redis::Client> {
    let client = infra::cache::connect(&service_url("TEST_REDIS_URL")?).expect("Redis URL parses");
    infra::cache::ping(&client).await.expect("Redis answers");

    Some(client)
}

/// Both services, for the tests that genuinely need each.
async fn services() -> Option<(PgPool, redis::Client)> {
    Some((postgres().await?, redis_client().await?))
}

/// Addresses are unique per test so runs do not collide with each other or with
/// leftovers from an earlier run.
fn unique_email(label: &str) -> String {
    format!("{label}-{}@bank.example", Uuid::new_v4())
}

fn refresh_record(user_id: Uuid, family_id: Uuid, token_hash: &str) -> RefreshTokenRecord {
    let now = Utc::now();
    RefreshTokenRecord {
        id: Uuid::new_v4(),
        user_id,
        family_id,
        mfa_verified: false,
        security_epoch: 0,
        token_hash: token_hash.to_owned(),
        issued_at: now,
        expires_at: now + Duration::days(7),
        used_at: None,
        revoked_at: None,
        revoked_reason: None,
        replaced_by: None,
    }
}

#[tokio::test]
async fn the_user_table_round_trips_an_entity_and_rejects_a_duplicate_address() {
    let Some((pool, _)) = services().await else {
        return;
    };
    let users = PgUserRepository::new(pool);

    let email = unique_email("round-trip");
    let user = User::new(email.clone(), "argon2-hash".into(), UserRole::User);
    let created = users.create(&user).await.expect("insert succeeds");

    assert_eq!(created.id, user.id);
    assert_eq!(created.email, email);
    assert_eq!(created.role, UserRole::User);
    assert!(created.is_active);

    let found = users.find_by_email(&email).await.unwrap().expect("found");
    assert_eq!(found.id, user.id);
    assert_eq!(found.password_hash, "argon2-hash");

    // The unique index is the authority, not a check-then-insert in Rust, so a
    // duplicate surfaces as a typed error rather than a raw database failure.
    let duplicate = User::new(email, "another-hash".into(), UserRole::User);
    let error = users
        .create(&duplicate)
        .await
        .expect_err("duplicate refused");
    assert!(matches!(error, ServiceError::EmailAlreadyRegistered));
}

#[tokio::test]
async fn user_updates_are_persisted_and_a_missing_user_is_reported() {
    let Some((pool, _)) = services().await else {
        return;
    };
    let users = PgUserRepository::new(pool);

    let user = User::new(unique_email("updates"), "hash".into(), UserRole::User);
    users.create(&user).await.unwrap();

    let promoted = users
        .update_role(user.id, UserRole::User, UserRole::Admin)
        .await
        .unwrap();
    assert_eq!(promoted.role, UserRole::Admin);

    // A stale authorization decision about a regular user cannot disable
    // the account after another request has promoted it.
    assert!(users
        .update_active(user.id, UserRole::User, false)
        .await
        .is_err());
    assert!(users.find_by_id(user.id).await.unwrap().unwrap().is_active);

    let disabled = users
        .update_active(user.id, UserRole::Admin, false)
        .await
        .unwrap();
    assert!(!disabled.is_active);

    users
        .update_password_hash(user.id, "a-new-hash", user.security_epoch)
        .await
        .unwrap();
    let reloaded = users.find_by_id(user.id).await.unwrap().unwrap();
    assert_eq!(reloaded.password_hash, "a-new-hash");
    assert_eq!(reloaded.role, UserRole::Admin);

    let missing = Uuid::new_v4();
    assert!(users.find_by_id(missing).await.unwrap().is_none());
    assert!(matches!(
        users
            .update_role(missing, UserRole::User, UserRole::User)
            .await,
        Err(ServiceError::UserNotFound(_))
    ));
}

#[tokio::test]
async fn rotation_consumes_a_token_exactly_once() {
    let Some((pool, _)) = services().await else {
        return;
    };
    let users = PgUserRepository::new(pool.clone());
    let tokens = PgRefreshTokenRepository::new(pool);

    let user = User::new(unique_email("rotation"), "hash".into(), UserRole::User);
    users.create(&user).await.unwrap();

    let family = Uuid::new_v4();
    let original = refresh_record(user.id, family, &Uuid::new_v4().to_string());
    tokens.insert(&original, 0).await.unwrap();

    let first_successor = refresh_record(user.id, family, &Uuid::new_v4().to_string());
    assert!(tokens.rotate(original.id, &first_successor).await.unwrap());

    // The conditional UPDATE is what makes this safe: the second attempt finds
    // no unconsumed row and reports failure rather than issuing a second
    // successor from the same token.
    let second_successor = refresh_record(user.id, family, &Uuid::new_v4().to_string());
    assert!(!tokens.rotate(original.id, &second_successor).await.unwrap());
    assert!(tokens
        .find_by_hash(&second_successor.token_hash)
        .await
        .unwrap()
        .is_none());

    let consumed = tokens
        .find_by_hash(&original.token_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(consumed.is_consumed());
    assert_eq!(consumed.replaced_by, Some(first_successor.id));
}

#[tokio::test]
async fn revoking_a_family_marks_the_whole_chain_and_records_why() {
    let Some((pool, _)) = services().await else {
        return;
    };
    let users = PgUserRepository::new(pool.clone());
    let tokens = PgRefreshTokenRepository::new(pool);

    let user = User::new(unique_email("families"), "hash".into(), UserRole::User);
    users.create(&user).await.unwrap();

    let burned = Uuid::new_v4();
    let spared = Uuid::new_v4();
    for family in [burned, burned, spared] {
        tokens
            .insert(
                &refresh_record(user.id, family, &Uuid::new_v4().to_string()),
                0,
            )
            .await
            .unwrap();
    }

    let changed = tokens
        .revoke_family(burned, RevocationReason::ReuseDetected, Utc::now())
        .await
        .unwrap();
    assert_eq!(changed, 2);

    let all = tokens.list_for_user(user.id).await.unwrap();
    assert_eq!(all.len(), 3);
    for record in &all {
        if record.family_id == burned {
            assert!(record.is_revoked());
            assert_eq!(record.revoked_reason.as_deref(), Some("reuse_detected"));
        } else {
            assert!(!record.is_revoked(), "an unrelated family must survive");
        }
    }

    // Revoking everything only touches what is still live, so the count
    // reflects the one remaining family rather than all three rows.
    let changed = tokens
        .revoke_all_for_user(user.id, RevocationReason::AdminRevoked, Utc::now())
        .await
        .unwrap();
    assert_eq!(changed, 1);
}

#[tokio::test]
async fn a_denied_token_id_is_remembered_and_an_expired_one_is_not_written() {
    let Some(redis) = redis_client().await else {
        return;
    };
    let store = RedisRevocationStore::new(
        redis,
        sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused")
            .unwrap(),
    );

    let jti = Uuid::new_v4();
    assert!(!store.has_cached_denial(jti).await.unwrap());

    store
        .cache_denial(jti, Utc::now() + Duration::minutes(15))
        .await
        .unwrap();
    assert!(store.has_cached_denial(jti).await.unwrap());

    // A token that has already expired is refused by verification anyway, so
    // writing a deny entry for it would only add a key that means nothing.
    let stale = Uuid::new_v4();
    store
        .cache_denial(stale, Utc::now() - Duration::minutes(1))
        .await
        .unwrap();
    assert!(!store.has_cached_denial(stale).await.unwrap());
}

#[tokio::test]
async fn the_token_version_starts_at_zero_and_only_moves_forward() {
    let Some(redis) = redis_client().await else {
        return;
    };
    let store = RedisRevocationStore::new(
        redis,
        sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused")
            .unwrap(),
    );
    let user_id = Uuid::new_v4();

    store.check_version(user_id, 0).await.unwrap();
    store.check_version(user_id, 2).await.unwrap();
    store.check_version(user_id, 2).await.unwrap();
    assert!(matches!(
        store.check_version(user_id, 1).await,
        Err(ServiceError::TokenRevoked)
    ));
    store.check_version(user_id, 2).await.unwrap();
}

#[tokio::test]
async fn the_shipped_grants_are_served_and_an_edit_is_visible_immediately() {
    let Some((pool, redis)) = services().await else {
        return;
    };
    let admin = User::new(unique_email("editor"), String::new(), UserRole::Admin);
    PgUserRepository::new(pool.clone())
        .create(&admin)
        .await
        .unwrap();
    let actor = secure_auth_service::domain::access::Actor {
        id: admin.id,
        role: admin.role,
    };
    let resolver =
        CachedPermissionResolver::new(pool, redis, 300, &support::test_config(15).mfa_key);

    let seeded = support::seed_grants();
    for role in UserRole::ALL {
        let from_database = resolver.permissions_for(role).await.unwrap();
        assert_eq!(
            &from_database,
            seeded.get(&role).unwrap(),
            "the {role} grants in the database must match the shipped migration"
        );
    }

    let reviewed_version = || async {
        resolver
            .grants()
            .await
            .unwrap()
            .into_iter()
            .find(|p| p.role == UserRole::Moderator)
            .unwrap()
            .version
    };
    // A warm cache must not extend a withdrawn permission's lifetime.
    let _ = resolver.permissions_for(UserRole::Moderator).await.unwrap();
    resolver
        .replace_role_permissions(
            actor,
            UserRole::Moderator,
            reviewed_version().await,
            &[Permission::ProfileRead],
        )
        .await
        .unwrap();

    let after = resolver.permissions_for(UserRole::Moderator).await.unwrap();
    assert_eq!(after.len(), 1);
    assert!(after.contains(&Permission::ProfileRead));

    // Put the seeded grants back so a rerun starts from the shipped state.
    let restored: Vec<Permission> = seeded
        .get(&UserRole::Moderator)
        .unwrap()
        .iter()
        .copied()
        .collect();
    resolver
        .replace_role_permissions(
            actor,
            UserRole::Moderator,
            reviewed_version().await,
            &restored,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn the_full_stack_signs_a_user_in_against_real_services() {
    let Some((pool, redis)) = services().await else {
        return;
    };

    // The same services the process builds at startup, over real adapters.
    let guard = infra::security::login::LoginGuard::new(
        redis.clone(),
        support::JWT_SECRET,
        infra::security::totp::TotpStore::new(pool.clone(), &[7; 32]),
    );
    let users = Arc::new(PgUserRepository::new(pool.clone()));
    let refresh_tokens = Arc::new(PgRefreshTokenRepository::new(pool.clone()));
    let revocations = Arc::new(RedisRevocationStore::new(redis, pool));
    let tokens = Arc::new(
        secure_auth_service::infra::security::token::TokenService::new(
            support::JWT_SECRET,
            support::JWT_ISSUER.into(),
            support::JWT_AUDIENCE.into(),
            15,
        ),
    );
    let issuer = users
        .create(&User::new(
            unique_email("issuer"),
            String::new(),
            UserRole::Admin,
        ))
        .await
        .unwrap();
    let auth = secure_auth_service::core::services::auth_service::AuthService::new(
        users,
        refresh_tokens,
        revocations.clone(),
        tokens.clone(),
        7,
        Arc::new(guard),
    );

    let email = unique_email("full-stack");
    let invitation = auth.invite(issuer.id, &email).await.unwrap();
    auth.register(
        &email,
        "correct-horse-battery",
        &invitation.invitation_token,
    )
    .await
    .unwrap();

    let issued = auth
        .login(
            &email,
            "correct-horse-battery",
            None,
            "127.0.0.1".parse().unwrap(),
        )
        .await
        .unwrap();
    let claims = tokens.verify_access_token(&issued.access_token).unwrap();
    assert_eq!(claims.role, UserRole::User);

    let rotated = auth.refresh(&issued.refresh_token).await.unwrap();
    assert_ne!(rotated.refresh_token, issued.refresh_token);

    // Presenting the spent token against real storage takes the same path the
    // in-memory tests cover, including the conditional UPDATE.
    let error = auth
        .refresh(&issued.refresh_token)
        .await
        .expect_err("reuse");
    assert!(matches!(error, ServiceError::RefreshTokenReuseDetected));

    let user_id = claims.user_id().unwrap();
    let fresh = auth
        .login(
            &email,
            "correct-horse-battery",
            None,
            "127.0.0.1".parse().unwrap(),
        )
        .await
        .unwrap();
    assert!(auth.refresh(&issued.refresh_token).await.is_err());
    let current = tokens.verify_access_token(&fresh.access_token).unwrap();
    assert_eq!(current.ver, 1);
    auth.check_session(user_id, &current).await.unwrap();
    assert!(matches!(
        revocations.check_version(user_id, 0).await,
        Err(ServiceError::TokenRevoked)
    ));
}

#[tokio::test]
async fn invitation_redemption_is_atomic_even_with_concurrent_requests() {
    use secure_auth_service::domain::invitation::Invitation;

    let Some(pool) = postgres().await else { return };
    let repo = PgUserRepository::new(pool.clone());
    let actor = repo
        .create(&User::new(
            unique_email("issuer"),
            String::new(),
            UserRole::Admin,
        ))
        .await
        .unwrap();
    let invitation = Invitation {
        id: Uuid::new_v4(),
        email: unique_email("invited"),
        issued_by: actor.id,
        token_hash: Uuid::new_v4().to_string(),
        expires_at: Utc::now() + Duration::hours(1),
    };
    repo.issue_invitation(&invitation).await.unwrap();
    let mut user = User::new(invitation.email.clone(), String::new(), UserRole::User);
    // Force the insert to fail after the invitation row has been claimed.
    user.id = actor.id;
    assert!(repo
        .create_invited(&user, &invitation.token_hash)
        .await
        .is_err());
    repo.check_invitation(&user.email, &invitation.token_hash)
        .await
        .unwrap();

    user.id = Uuid::new_v4();
    let mut other = user.clone();
    other.id = Uuid::new_v4();
    let (first, second) = tokio::join!(
        repo.create_invited(&user, &invitation.token_hash),
        repo.create_invited(&other, &invitation.token_hash)
    );
    assert!(matches!(
        (first, second),
        (Ok(_), Err(ServiceError::InvalidInvitation))
            | (Err(ServiceError::InvalidInvitation), Ok(_))
    ));
    assert!(matches!(
        repo.issue_invitation(&invitation).await,
        Err(ServiceError::EmailAlreadyRegistered)
    ));
}

#[tokio::test]
async fn invitations_require_a_live_issuer_and_an_unexpired_current_digest() {
    use secure_auth_service::domain::invitation::Invitation;

    let Some(pool) = postgres().await else { return };
    let repo = PgUserRepository::new(pool);
    let actor = repo
        .create(&User::new(
            unique_email("issuer"),
            String::new(),
            UserRole::Admin,
        ))
        .await
        .unwrap();
    let user = User::new(unique_email("recipient"), String::new(), UserRole::User);
    let mut invitation = Invitation {
        id: Uuid::new_v4(),
        email: user.email.clone(),
        issued_by: actor.id,
        token_hash: Uuid::new_v4().to_string(),
        expires_at: Utc::now() - Duration::minutes(1),
    };
    repo.issue_invitation(&invitation).await.unwrap();
    assert!(matches!(
        repo.create_invited(&user, &invitation.token_hash).await,
        Err(ServiceError::InvalidInvitation)
    ));
    invitation.expires_at = Utc::now() + Duration::hours(1);
    invitation.id = Uuid::new_v4();
    invitation.token_hash = Uuid::new_v4().to_string();
    repo.issue_invitation(&invitation).await.unwrap();
    repo.revoke_invitation(invitation.id, actor.id)
        .await
        .unwrap();
    assert!(matches!(
        repo.create_invited(&user, &invitation.token_hash).await,
        Err(ServiceError::InvalidInvitation)
    ));
    invitation.id = Uuid::new_v4();
    invitation.token_hash = Uuid::new_v4().to_string();
    repo.issue_invitation(&invitation).await.unwrap();
    repo.update_role(actor.id, UserRole::Admin, UserRole::Moderator)
        .await
        .unwrap();
    assert!(matches!(
        repo.create_invited(&user, &invitation.token_hash).await,
        Err(ServiceError::InvalidInvitation)
    ));
    assert!(matches!(
        repo.issue_invitation(&invitation).await,
        Err(ServiceError::PermissionDenied(_))
    ));
    assert!(repo.find_by_email(&user.email).await.unwrap().is_none());
}

#[tokio::test]
async fn suspended_issuer_cannot_change_or_redeem_pending_invitations() {
    use secure_auth_service::domain::invitation::Invitation;

    let Some(pool) = postgres().await else { return };
    let repo = PgUserRepository::new(pool.clone());
    let issuer = repo
        .create(&User::new(
            unique_email("issuer"),
            String::new(),
            UserRole::Admin,
        ))
        .await
        .unwrap();
    let recipient = User::new(unique_email("recipient"), String::new(), UserRole::User);
    let mut invitation = Invitation {
        id: Uuid::new_v4(),
        email: recipient.email.clone(),
        issued_by: issuer.id,
        token_hash: Uuid::new_v4().to_string(),
        expires_at: Utc::now() + Duration::hours(1),
    };
    repo.issue_invitation(&invitation).await.unwrap();
    let first = invitation.id;
    invitation.id = Uuid::new_v4();
    invitation.token_hash = Uuid::new_v4().to_string();
    repo.issue_invitation(&invitation).await.unwrap();
    sqlx::query("UPDATE users SET incident_blocked=true WHERE id=$1")
        .bind(issuer.id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        repo.create_invited(&recipient, &invitation.token_hash)
            .await,
        Err(ServiceError::InvalidInvitation)
    ));
    assert!(matches!(
        repo.revoke_invitation(invitation.id, issuer.id).await,
        Err(ServiceError::PermissionDenied(_))
    ));
    assert!(matches!(
        repo.issue_invitation(&invitation).await,
        Err(ServiceError::PermissionDenied(_))
    ));
    repo.check_invitation(&recipient.email, &invitation.token_hash)
        .await
        .unwrap();
    assert!(repo
        .find_by_email(&recipient.email)
        .await
        .unwrap()
        .is_none());
    let other = repo
        .create(&User::new(
            unique_email("backup"),
            String::new(),
            UserRole::Admin,
        ))
        .await
        .unwrap();
    repo.revoke_invitation(invitation.id, other.id)
        .await
        .unwrap();
    let events: Vec<(String, Uuid, Uuid)> = sqlx::query_as(
        "SELECT action, actor_id, evidence_id FROM security_audit
         WHERE subject_id=$1 AND action LIKE 'invitation.%' ORDER BY sequence",
    )
    .bind(issuer.id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            ("invitation.issued".into(), issuer.id, first),
            ("invitation.replaced".into(), issuer.id, first),
            ("invitation.issued".into(), issuer.id, invitation.id),
            ("invitation.revoked".into(), other.id, invitation.id),
        ]
    );
}

#[tokio::test]
async fn concurrent_withdrawals_and_redelivery_preserve_the_newest_revision() {
    use redis::AsyncCommands;
    let Some((pool, redis)) = services().await else {
        return;
    };
    let user = User::new(unique_email("delivery"), String::new(), UserRole::User);
    PgUserRepository::new(pool.clone())
        .create(&user)
        .await
        .unwrap();
    let ledger = PgRefreshTokenRepository::new(pool.clone());
    let revoke = || ledger.revoke_all_for_user(user.id, RevocationReason::AdminRevoked, Utc::now());
    let (first, second) = tokio::join!(revoke(), revoke());
    assert_eq!((first.unwrap(), second.unwrap()), (0, 0));
    let revisions: Vec<i64> = sqlx::query_scalar(
        "SELECT token_version FROM security_audit WHERE subject_id=$1
         AND action='revision.admin_revoked' ORDER BY sequence",
    )
    .bind(user.id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(revisions, [1, 2]);

    // A login authenticated before withdrawal must not create a new chain.
    let stale = refresh_record(user.id, Uuid::new_v4(), &Uuid::new_v4().to_string());
    assert!(matches!(
        ledger.insert(&stale, 0).await,
        Err(ServiceError::TokenRevoked)
    ));
    let store = RedisRevocationStore::new(redis.clone(), pool.clone());
    let key = format!("rev:user:{}", user.id);
    let mut conn = redis.get_multiplexed_async_connection().await.unwrap();
    // Simulate a crash after SET but before acknowledgement. A second
    // replica skips the leased row and delivers the older event first.
    store.check_version(user.id, 2).await.unwrap();
    sqlx::query(
        "UPDATE revocation_outbox SET attempts=1,next_attempt=now()+interval '1 minute'
                 WHERE user_id=$1 AND version=2",
    )
    .bind(user.id)
    .execute(&pool)
    .await
    .unwrap();
    store.sync_pending(user.id).await.unwrap();
    let remaining: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM revocation_outbox WHERE user_id=$1")
            .bind(user.id)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, [2]);
    assert_eq!(conn.get::<_, i64>(&key).await.unwrap(), 2);
    sqlx::query("UPDATE revocation_outbox SET next_attempt=now() WHERE user_id=$1")
        .bind(user.id)
        .execute(&pool)
        .await
        .unwrap();
    let (a, b) = tokio::join!(store.sync_pending(user.id), store.sync_pending(user.id));
    a.unwrap();
    b.unwrap();
    assert_eq!(conn.get::<_, i64>(&key).await.unwrap(), 2);
    let pending: i64 =
        sqlx::query_scalar("SELECT count(*) FROM revocation_outbox WHERE user_id=$1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(pending, 0);
}

#[tokio::test]
async fn a_failed_enqueue_rolls_back_password_revision_and_family_changes() {
    let Some(pool) = postgres().await else { return };
    let users = PgUserRepository::new(pool.clone());
    let ledger = PgRefreshTokenRepository::new(pool.clone());
    let user = User::new(unique_email("rollback"), "before".into(), UserRole::User);
    users.create(&user).await.unwrap();
    let record = refresh_record(user.id, Uuid::new_v4(), &Uuid::new_v4().to_string());
    ledger.insert(&record, 0).await.unwrap();
    // Force a constraint violation only for this subject.
    sqlx::query(
        "INSERT INTO revocation_outbox(user_id,version,next_attempt) VALUES ($1,1,'infinity')",
    )
    .bind(user.id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(users
        .update_password_hash(user.id, "after", 0)
        .await
        .is_err());
    let unchanged = users.find_by_id(user.id).await.unwrap().unwrap();
    assert_eq!(unchanged.password_hash, "before");
    assert_eq!(unchanged.token_version, 0);
    assert!(!ledger.list_for_user(user.id).await.unwrap()[0].is_revoked());
    sqlx::query("DELETE FROM revocation_outbox WHERE user_id=$1")
        .bind(user.id)
        .execute(&pool)
        .await
        .unwrap();
    users
        .update_password_hash(user.id, "after", 0)
        .await
        .unwrap();
    assert_eq!(
        users
            .find_by_id(user.id)
            .await
            .unwrap()
            .unwrap()
            .token_version,
        1
    );
    assert!(ledger.list_for_user(user.id).await.unwrap()[0].is_revoked());
}
