//! Exercise policy races against real adapters in a private schema per test.
mod support;

use redis::AsyncCommands;
use secure_auth_service::{
    api::routes::build_router,
    build_state,
    core::{
        error::ServiceError,
        ports::{PermissionResolver, UserRepository},
    },
    domain::{
        access::Actor,
        permission::Permission,
        user::{User, UserRole},
    },
    infra::{
        self,
        repo::{permission_repo::CachedPermissionResolver, user_repo::PgUserRepository},
    },
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use uuid::Uuid;

const TARGET: UserRole = UserRole::Moderator;

struct Fixture {
    schema: String,
    pool: PgPool,
    redis: redis::Client,
    editor: Actor,
}

async fn account(pool: &PgPool, role: UserRole) -> Actor {
    let user = User::new(
        format!("{}@bank.example", Uuid::new_v4()),
        String::new(),
        role,
    );
    PgUserRepository::new(pool.clone())
        .create(&user)
        .await
        .unwrap();
    Actor { id: user.id, role }
}

impl Fixture {
    async fn new() -> Option<Self> {
        let (Ok(db), Ok(url)) = (
            std::env::var("TEST_DATABASE_URL"),
            std::env::var("TEST_REDIS_URL"),
        ) else {
            assert!(
                std::env::var_os("REQUIRE_INTEGRATION_TESTS").is_none(),
                "Both test services are required"
            );
            eprintln!("Skipping policy tests without TEST_DATABASE_URL and TEST_REDIS_URL");
            return None;
        };
        let redis = infra::cache::connect(&url).unwrap();
        infra::cache::ping(&redis).await.unwrap();
        let schema = format!("policy_{}", Uuid::new_v4().simple());
        let search = format!("SET search_path TO {schema}");
        let pool = PgPoolOptions::new()
            .max_connections(6)
            .after_connect(move |conn, _| {
                let search = search.clone();
                Box::pin(async move {
                    sqlx::query(&search).execute(conn).await?;
                    Ok(())
                })
            })
            .connect(&db)
            .await
            .unwrap();
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&pool)
            .await
            .unwrap();
        infra::db::run_migrations(&pool).await.unwrap();
        let editor = account(&pool, UserRole::Admin).await;
        Some(Self {
            schema,
            pool,
            redis,
            editor,
        })
    }

    async fn finish(self) {
        sqlx::query(&format!("DROP SCHEMA {} CASCADE", self.schema))
            .execute(&self.pool)
            .await
            .unwrap();
        self.pool.close().await;
    }

    fn resolver(&self) -> CachedPermissionResolver {
        CachedPermissionResolver::new(
            self.pool.clone(),
            self.redis.clone(),
            300,
            &support::test_config(15).mfa_key,
        )
    }

    async fn version(&self, role: UserRole) -> Uuid {
        sqlx::query_scalar("SELECT version FROM role_policy_versions WHERE role=$1")
            .bind(role.as_str())
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

async fn directory(router: &axum::Router, token: &str) -> u16 {
    support::request(router, "GET", "/api/v1/admin/users", None, Some(token))
        .await
        .0
        .as_u16()
}

#[tokio::test]
async fn delayed_fill_cannot_restore_a_withdrawn_grant_on_another_instance() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let reader = account(&f.pool, TARGET).await;
    let state = || build_state(support::test_config(15), f.pool.clone(), f.redis.clone());
    let first = state();
    let token = first
        .tokens
        .issue_access_token(reader.id, TARGET, 0, false)
        .unwrap()
        .0;
    let second = build_router(state());
    assert_eq!(directory(&build_router(first), &token).await, 200);
    let mut conn = f.redis.get_multiplexed_async_connection().await.unwrap();
    let old = format!("perms:v2:moderator:{}", f.version(TARGET).await);
    let bytes: Vec<u8> = conn.get(&old).await.unwrap();
    assert!(!bytes.is_empty());
    let resolver = f.resolver();
    resolver
        .replace_role_permissions(f.editor, TARGET, f.version(TARGET).await, &[])
        .await
        .unwrap();
    let new = format!("perms:v2:moderator:{}", f.version(TARGET).await);
    assert_ne!(old, new);
    // Finish an old reader's SET after the edit. Also copy a valid record
    // under the wrong version and corrupt an otherwise valid tag.
    conn.set_ex::<_, _, ()>(&old, &bytes, 300).await.unwrap();
    assert_eq!(directory(&second, &token).await, 403);
    let mut corrupt: Vec<u8> = conn.get(&new).await.unwrap();
    corrupt[0] ^= 1;
    for value in [bytes, corrupt, vec![0]] {
        conn.set_ex::<_, _, ()>(&new, &value, 300).await.unwrap();
        assert_eq!(directory(&second, &token).await, 403);
        assert_ne!(conn.get::<_, Vec<u8>>(&new).await.unwrap(), value);
    }
    assert!(conn.ttl::<_, i64>(&new).await.unwrap() > 0);
    resolver
        .replace_role_permissions(
            f.editor,
            TARGET,
            f.version(TARGET).await,
            &[Permission::UsersRead],
        )
        .await
        .unwrap();
    assert_eq!(directory(&second, &token).await, 200);
    f.finish().await;
}

#[tokio::test]
async fn only_one_competing_replacement_can_commit_for_a_reviewed_version() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let resolver = f.resolver();
    resolver
        .replace_role_permissions(f.editor, TARGET, f.version(TARGET).await, &[])
        .await
        .unwrap();
    let empty = f.version(TARGET).await;
    let unrelated = f.version(UserRole::User).await;
    let other = f.resolver();
    let (left, right) = tokio::join!(
        resolver.replace_role_permissions(f.editor, TARGET, empty, &[Permission::UsersRead]),
        other.replace_role_permissions(f.editor, TARGET, empty, &[Permission::ProfileRead]),
    );
    let winner = match (left, right) {
        (Ok(()), Err(ServiceError::PolicyConflict)) => Permission::UsersRead,
        (Err(ServiceError::PolicyConflict), Ok(())) => Permission::ProfileRead,
        result => panic!("expected one winner and one conflict, got {result:?}"),
    };
    let final_version = f.version(TARGET).await;
    let grants = resolver.permissions_for(TARGET).await.unwrap();
    assert_eq!(grants.len(), 1);
    assert!(grants.contains(&winner));
    resolver
        .replace_role_permissions(f.editor, TARGET, final_version, &[winner, winner])
        .await
        .unwrap();
    assert_eq!(f.version(TARGET).await, final_version);
    assert_eq!(f.version(UserRole::User).await, unrelated);
    let chain: Vec<(Uuid, Uuid, Vec<String>, Vec<String>)> = sqlx::query_as(
        "SELECT previous_version,version,previous_permissions,permissions
         FROM role_policy_audit WHERE actor_id=$1 AND role='moderator' ORDER BY sequence",
    )
    .bind(f.editor.id)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].1, empty);
    for pair in chain.windows(2) {
        assert_eq!(pair[0].1, pair[1].0);
        assert_eq!(pair[0].3, pair[1].2);
    }
    assert_eq!(chain[1].1, final_version);
    assert_eq!(chain[1].3, [winner.as_str()]);
    assert!(sqlx::query("DELETE FROM role_policy_audit")
        .execute(&f.pool)
        .await
        .is_err());
    f.finish().await;
}

#[tokio::test]
async fn missing_authority_or_failed_audit_prevents_the_entire_edit() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let resolver = f.resolver();
    let before = f.version(TARGET).await;
    let original = resolver.grants().await.unwrap();
    sqlx::query("ALTER TABLE role_policy_audit ADD CONSTRAINT reject_write CHECK (false)")
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        resolver
            .replace_role_permissions(f.editor, TARGET, f.version(TARGET).await, &[])
            .await,
        Err(ServiceError::Internal(_))
    ));
    assert_eq!(f.version(TARGET).await, before);
    assert_eq!(resolver.grants().await.unwrap(), original);

    // Simulate losing the editor grant after middleware admitted the request.
    assert!(resolver
        .permissions_for(f.editor.role)
        .await
        .unwrap()
        .contains(&Permission::RolesWrite));
    sqlx::query("DELETE FROM role_permissions WHERE role='admin' AND permission='roles:write'")
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        resolver
            .replace_role_permissions(f.editor, TARGET, Uuid::new_v4(), &[])
            .await,
        Err(ServiceError::PermissionDenied(Permission::RolesWrite))
    ));
    sqlx::query("UPDATE users SET incident_blocked=true WHERE id=$1")
        .bind(f.editor.id)
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(matches!(
        resolver
            .replace_role_permissions(f.editor, TARGET, Uuid::new_v4(), &[])
            .await,
        Err(ServiceError::AccessDenied)
    ));
    assert_eq!(f.version(TARGET).await, before);
    f.finish().await;
}

#[tokio::test]
async fn maintenance_sql_rotates_both_roles_and_a_missing_version_fails_closed() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let resolver = f.resolver();
    let source = f.version(TARGET).await;
    let dest = f.version(UserRole::User).await;
    sqlx::query("UPDATE role_permissions SET role='user' WHERE role='moderator' AND permission='users:read'")
        .execute(&f.pool).await.unwrap();
    assert_ne!(f.version(TARGET).await, source);
    assert_ne!(f.version(UserRole::User).await, dest);
    assert!(resolver
        .permissions_for(UserRole::User)
        .await
        .unwrap()
        .contains(&Permission::UsersRead));
    sqlx::query("TRUNCATE role_permissions")
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(resolver
        .permissions_for(UserRole::User)
        .await
        .unwrap()
        .is_empty());
    sqlx::query("DELETE FROM role_policy_versions WHERE role='user'")
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(resolver.permissions_for(UserRole::User).await.is_err());
    assert!(resolver.grants().await.is_err());
    f.finish().await;
}

#[tokio::test]
async fn an_unreachable_permission_cache_cannot_turn_a_commit_into_a_failure() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let offline = CachedPermissionResolver::new(
        f.pool.clone(),
        infra::cache::connect("redis://127.0.0.1:1").unwrap(),
        300,
        &support::test_config(15).mfa_key,
    );
    assert!(f
        .resolver()
        .permissions_for(TARGET)
        .await
        .unwrap()
        .contains(&Permission::UsersRead));
    offline
        .replace_role_permissions(f.editor, TARGET, f.version(TARGET).await, &[])
        .await
        .unwrap();
    assert!(offline.permissions_for(TARGET).await.unwrap().is_empty());
    assert!(f
        .resolver()
        .permissions_for(TARGET)
        .await
        .unwrap()
        .is_empty());
    f.finish().await;
}

async fn operator(f: &Fixture) -> (axum::Router, String, String, Uuid) {
    use infra::security::{hashing::hash_password, totp::TotpStore};
    let admin = User::new(
        format!("{}@bank.example", Uuid::new_v4()),
        hash_password(support::DEFAULT_PASSWORD).unwrap(),
        UserRole::Admin,
    );
    PgUserRepository::new(f.pool.clone())
        .create(&admin)
        .await
        .unwrap();
    let config = support::test_config(15);
    let seed = TotpStore::new(f.pool.clone(), &config.mfa_key)
        .provision(&admin.email)
        .await
        .unwrap();
    let state = build_state(config, f.pool.clone(), f.redis.clone());
    let token = state
        .tokens
        .issue_access_token(admin.id, admin.role, 0, true)
        .unwrap()
        .0;
    (build_router(state), token, seed, admin.id)
}

async fn review(router: &axum::Router, token: &str) -> serde_json::Value {
    let (status, body) =
        support::request(router, "GET", "/api/v1/admin/roles", None, Some(token)).await;
    assert_eq!(status.as_u16(), 200);
    let policies = body.as_array().unwrap();
    assert_eq!(policies.len(), UserRole::ALL.len());
    policies
        .iter()
        .find(|p| p["role"] == "moderator")
        .unwrap()
        .clone()
}

#[tokio::test]
async fn a_confirmed_http_edit_records_the_actual_operator_once() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let (router, token, seed, admin_id) = operator(&f).await;
    let body = serde_json::json!({
        "expected_version": review(&router, &token).await["version"],
        "permissions": ["profile:read"],
        "proof": {"password": support::DEFAULT_PASSWORD, "totp": support::current_code(&seed)}
    });
    for expected in [204, 401] {
        let (status, _) = support::request(
            &router,
            "PUT",
            "/api/v1/admin/roles/moderator/permissions",
            Some(body.clone()),
            Some(&token),
        )
        .await;
        assert_eq!(status.as_u16(), expected);
    }
    let entries: Vec<(Uuid, Uuid, Vec<String>)> = sqlx::query_as(
        "SELECT actor_id,version,permissions FROM role_policy_audit WHERE role='moderator'",
    )
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        entries,
        [(
            admin_id,
            f.version(TARGET).await,
            vec!["profile:read".to_owned()]
        )]
    );
    f.finish().await;
}

#[tokio::test]
async fn a_stale_http_form_cannot_restore_access_or_reuse_the_proof() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let (router, token, seed, _) = operator(&f).await;
    let old = review(&router, &token).await;
    let version = serde_json::from_value(old["version"].clone()).unwrap();
    f.resolver()
        .replace_role_permissions(f.editor, TARGET, version, &[])
        .await
        .unwrap();
    let committed = f.version(TARGET).await;
    let body = serde_json::json!({
        "expected_version": version,
        "permissions": old["permissions"],
        "proof": {"password": support::DEFAULT_PASSWORD, "totp": support::current_code(&seed)}
    });
    for expected in [409, 401] {
        let (status, response) = support::request(
            &router,
            "PUT",
            "/api/v1/admin/roles/moderator/permissions",
            Some(body.clone()),
            Some(&token),
        )
        .await;
        assert_eq!(status.as_u16(), expected);
        if expected == 409 {
            assert_eq!(response["error"], "policy_conflict");
        }
    }
    let current = review(&router, &token).await;
    assert_eq!(current["version"], committed.to_string());
    assert_eq!(current["permissions"], serde_json::json!([]));
    let events: Vec<Uuid> = sqlx::query_scalar("SELECT version FROM role_policy_audit")
        .fetch_all(&f.pool)
        .await
        .unwrap();
    assert_eq!(events, [committed]);
    f.finish().await;
}

#[tokio::test]
async fn restoring_the_same_grants_does_not_revalidate_an_old_form() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let resolver = f.resolver();
    let initial = resolver
        .grants()
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.role == TARGET)
        .unwrap();
    resolver
        .replace_role_permissions(f.editor, TARGET, initial.version, &[])
        .await
        .unwrap();
    resolver
        .replace_role_permissions(
            f.editor,
            TARGET,
            f.version(TARGET).await,
            &initial.permissions,
        )
        .await
        .unwrap();
    let restored = f.version(TARGET).await;
    assert_ne!(initial.version, restored);
    for stale in [initial.version, f.version(UserRole::User).await] {
        assert!(matches!(
            resolver
                .replace_role_permissions(f.editor, TARGET, stale, &initial.permissions)
                .await,
            Err(ServiceError::PolicyConflict)
        ));
    }
    assert_eq!(f.version(TARGET).await, restored);
    f.finish().await;
}

#[tokio::test]
async fn the_directory_never_offers_an_incomplete_policy_for_editing() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    sqlx::query("INSERT INTO role_permissions(role,permission) VALUES ('moderator','future:read')")
        .execute(&f.pool)
        .await
        .unwrap();
    assert!(f.resolver().grants().await.is_err());
    f.finish().await;
}
