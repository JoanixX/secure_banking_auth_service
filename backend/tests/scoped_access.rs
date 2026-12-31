//! Exercise the same authenticated router and transactional adapter used in production.
mod support;

use axum::{http::StatusCode, Router};
use secure_auth_service::api::routes::build_router;
use secure_auth_service::core::ports::UserRepository;
use secure_auth_service::domain::user::{User, UserRole};
use secure_auth_service::infra::repo::user_repo::PgUserRepository;
use secure_auth_service::infra::security::token::TokenService;
use secure_auth_service::{build_state, infra};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

// Share only the expensive fixture hash. All checks still run through Argon2.
static HASH: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    infra::security::hashing::hash_password(support::DEFAULT_PASSWORD).unwrap()
});

struct Client {
    id: Uuid,
    token: String,
    router: Router,
}

impl Client {
    async fn call(&self, method: &str, path: &str, payload: Value, expected: u16) -> Value {
        let (status, body) = support::request(
            &self.router,
            method,
            &format!("/api/v1{path}"),
            (!payload.is_null()).then_some(payload),
            Some(&self.token),
        )
        .await;
        assert_eq!(status.as_u16(), expected, "{method} {path}: {body}");
        body
    }

    async fn grant(&self, path: &str, mut body: Value, expected: u16) {
        body["proof"] = json!({"password":support::DEFAULT_PASSWORD});
        self.call("PUT", path, body, expected).await;
    }

    async fn create(&self, path: &str) -> Uuid {
        let body = self
            .call(
                "POST",
                path,
                json!({"name": format!("finance-{}", Uuid::new_v4())}),
                201,
            )
            .await;
        serde_json::from_value(body["id"].clone()).unwrap()
    }

    async fn check(&self, scope: &str, permission: &str, expected: u16) {
        self.call(
            "POST",
            &format!("{scope}/check"),
            json!({"permission": permission}),
            expected,
        )
        .await;
    }
}

struct Fixture {
    router: Router,
    tokens: Arc<TokenService>,
    users: PgUserRepository,
    pool: sqlx::PgPool,
}

impl Fixture {
    async fn new() -> Option<Self> {
        let (Ok(db), Ok(cache)) = (
            std::env::var("TEST_DATABASE_URL"),
            std::env::var("TEST_REDIS_URL"),
        ) else {
            assert!(
                std::env::var_os("REQUIRE_INTEGRATION_TESTS").is_none(),
                "scoped access requires both services"
            );
            eprintln!("skipping scoped access without TEST_DATABASE_URL and TEST_REDIS_URL");
            return None;
        };
        let pool = infra::db::connect(&db, 5).await.unwrap();
        infra::db::run_migrations(&pool).await.unwrap();
        let redis = infra::cache::connect(&cache).unwrap();
        let mut config = support::test_config(15);
        config.jwt_secret = secure_auth_service::domain::oidc::random_token();
        let state = build_state(config, pool.clone(), redis);
        Some(Self {
            tokens: state.tokens.clone(),
            router: build_router(state),
            users: PgUserRepository::new(pool.clone()),
            pool,
        })
    }

    // Each case uses an independent operator so that the test never
    // reuses an accepted time step or waits for the next one.
    async fn operator_write(
        &self,
        role: UserRole,
        method: &str,
        path: &str,
        mut body: Value,
        expected: u16,
    ) {
        use secure_auth_service::infra::security::totp::TotpStore;
        let user = User::new(
            format!("{}@bank.example", Uuid::new_v4()),
            HASH.clone(),
            role,
        );
        self.users.create(&user).await.unwrap();
        let seed = TotpStore::new(self.pool.clone(), &support::test_config(15).mfa_key)
            .provision(&user.email)
            .await
            .unwrap();
        let (token, _) = self
            .tokens
            .issue_access_token(user.id, role, 0, true)
            .unwrap();
        let caller = Client {
            id: user.id,
            token,
            router: self.router.clone(),
        };
        body["proof"] =
            json!({"password":support::DEFAULT_PASSWORD, "totp":support::current_code(&seed)});
        caller.call(method, path, body.clone(), expected).await;
        if expected == 200 {
            caller.call(method, path, body, 401).await;
        }
    }

    async fn client(&self, role: UserRole) -> Client {
        let user = User::new(
            format!("{}@bank.example", Uuid::new_v4()),
            HASH.clone(),
            role,
        );
        self.users.create(&user).await.unwrap();
        let (token, _) = self
            .tokens
            .issue_access_token(user.id, role, 0, role.requires_mfa())
            .unwrap();
        Client {
            id: user.id,
            token,
            router: self.router.clone(),
        }
    }
}

async fn enroll(f: &Fixture, scope: &str, user: &Client, membership: &str) {
    f.operator_write(
        UserRole::SuperAdmin,
        "PUT",
        &format!("/admin{scope}/members/{}", user.id),
        json!({"membership": membership}),
        204,
    )
    .await;
}

#[tokio::test]
async fn manager_can_grant_exactly_five_of_seventeen_members_in_one_team() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let root = f.client(UserRole::SuperAdmin).await;
    let manager = f.client(UserRole::User).await;
    let app = root.create("/admin/applications").await;
    let other = root.create("/admin/applications").await;
    let team = root
        .create(&format!("/admin/applications/{app}/teams"))
        .await;
    let another = root
        .create(&format!("/admin/applications/{app}/teams"))
        .await;
    let catalog = root
        .call("GET", "/admin/applications", Value::Null, 200)
        .await;
    let find_app = |id: Uuid| {
        catalog
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == json!(id))
            .unwrap()
    };
    assert_eq!(find_app(app)["teams"].as_array().unwrap().len(), 2);
    assert_eq!(find_app(other)["teams"], json!([]));
    manager
        .call("GET", "/admin/applications", Value::Null, 403)
        .await;
    let scope = format!("/applications/{app}/teams/{team}");
    let assignments = format!("/admin{scope}/managers/{}/assignments", manager.id);
    enroll(&f, &scope, &manager, "manager").await;

    let mut members = Vec::new();
    for _ in 0..17 {
        let member = f.client(UserRole::User).await;
        members.push(member);
    }
    let all: Vec<_> = members.iter().map(|m| m.id).collect();
    f.operator_write(
        UserRole::SuperAdmin,
        "PUT",
        &format!("/admin{scope}/members"),
        json!({"membership":"member","user_ids":all}),
        204,
    )
    .await;
    let ids = &all[..5];
    let selection = json!({"user_ids": ids});
    f.operator_write(
        UserRole::SuperAdmin,
        "PUT",
        &assignments,
        selection.clone(),
        204,
    )
    .await;
    let roster = manager
        .call("GET", &format!("{scope}/members"), Value::Null, 200)
        .await;
    assert_eq!(roster.as_array().unwrap().len(), 5);
    for row in roster.as_array().unwrap() {
        assert!(ids.iter().any(|id| row["user_id"] == json!(id)));
    }

    let batch = format!("{scope}/members/access");
    manager
        .grant(&batch, json!({"role":"approver","user_ids":&all[..6]}), 403)
        .await;
    let count = |action: &'static str| {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM security_audit
             WHERE team_id=$1 AND actor_id=$2 AND action=$3 AND evidence_id=$2",
        )
        .bind(team)
        .bind(manager.id)
        .bind(action)
        .fetch_one(&f.pool)
    };
    assert_eq!(count("access.approver").await.unwrap(), 0);
    for member in &members {
        member.check(&scope, "payments:read", 403).await;
    }
    manager
        .grant(&batch, json!({"role":"viewer","user_ids":ids}), 204)
        .await;
    assert_eq!(count("access.viewer").await.unwrap(), 5);
    for (i, member) in members.iter().enumerate() {
        member
            .check(&scope, "payments:read", if i < 5 { 204 } else { 403 })
            .await;
        member.check(&scope, "payments:approve", 403).await;
    }

    let target = &members[0];
    let path = format!("{scope}/members/{}/access", target.id);
    manager.grant(&path, json!({"role":"approver"}), 204).await;
    f.operator_write(UserRole::SuperAdmin, "PUT", &assignments, selection, 204)
        .await;
    target.check(&scope, "payments:approve", 204).await;
    let mine = target.call("GET", "/me/access", Value::Null, 200).await;
    assert_eq!(mine[0]["access_role"], "approver");
    target
        .check(
            &format!("/applications/{other}/teams/{team}"),
            "payments:approve",
            403,
        )
        .await;
    target
        .check(
            &format!("/applications/{app}/teams/{another}"),
            "payments:approve",
            403,
        )
        .await;
    manager.grant(&path, json!({"role":"none"}), 204).await;
    target.check(&scope, "payments:read", 403).await;
    manager.grant(&path, json!({"role":"viewer"}), 204).await;
    f.operator_write(
        UserRole::SuperAdmin,
        "PUT",
        &assignments,
        json!({"user_ids":[]}),
        204,
    )
    .await;
    target.check(&scope, "payments:read", 403).await;
    assert_eq!(count("access.approver").await.unwrap(), 1);
}

#[tokio::test]
async fn conflicts_roll_back_and_membership_changes_retire_grants() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let root = f.client(UserRole::SuperAdmin).await;
    let app = root.create("/admin/applications").await;
    let team = root
        .create(&format!("/admin/applications/{app}/teams"))
        .await;
    let scope = format!("/applications/{app}/teams/{team}");
    let first = f.client(UserRole::User).await;
    let second = f.client(UserRole::User).await;
    let member = f.client(UserRole::User).await;
    let other = f.client(UserRole::User).await;
    let assignments = |id| format!("/admin{scope}/managers/{id}/assignments");
    let access = format!("{scope}/members/{}/access", member.id);
    for manager in [&first, &second] {
        enroll(&f, &scope, manager, "manager").await;
    }
    for person in [&member, &other] {
        enroll(&f, &scope, person, "member").await;
    }
    f.operator_write(
        UserRole::SuperAdmin,
        "PUT",
        &assignments(first.id),
        json!({"user_ids":[member.id]}),
        204,
    )
    .await;
    f.operator_write(
        UserRole::SuperAdmin,
        "PUT",
        &assignments(second.id),
        json!({"user_ids":[other.id]}),
        204,
    )
    .await;
    for invalid in [
        vec![member.id, member.id],
        vec![first.id],
        vec![other.id],
        vec![second.id],
        vec![Uuid::new_v4()],
    ] {
        f.operator_write(
            UserRole::SuperAdmin,
            "PUT",
            &assignments(first.id),
            json!({"user_ids":invalid}),
            422,
        )
        .await;
    }
    first.grant(&access, json!({"role":"approver"}), 204).await;
    second.grant(&access, json!({"role":"viewer"}), 403).await;
    member
        .call("GET", &format!("{scope}/members"), Value::Null, 403)
        .await;
    first
        .grant(
            &format!("{scope}/members/{}/access", first.id),
            json!({"role":"approver"}),
            403,
        )
        .await;
    first.grant(&access, json!({"role":"admin"}), 400).await;
    enroll(&f, &scope, &first, "manager").await;
    member.check(&scope, "payments:approve", 204).await;
    enroll(&f, &scope, &first, "absent").await;
    member.check(&scope, "payments:approve", 403).await;
    first.grant(&access, json!({"role":"viewer"}), 403).await;
    enroll(&f, &scope, &first, "manager").await;
    f.operator_write(
        UserRole::SuperAdmin,
        "PUT",
        &assignments(first.id),
        json!({"user_ids":[member.id]}),
        204,
    )
    .await;
    first.grant(&access, json!({"role":"viewer"}), 204).await;
    f.users
        .update_active(first.id, UserRole::User, false)
        .await
        .unwrap();
    f.users
        .update_active(first.id, UserRole::User, true)
        .await
        .unwrap();
    member.check(&scope, "payments:read", 403).await;
}

#[tokio::test]
async fn super_admin_is_provisioned_outside_the_role_editor() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let root = f.client(UserRole::SuperAdmin).await;
    let admin = f.client(UserRole::Admin).await;
    let ordinary = f.client(UserRole::User).await;
    let path = format!("/admin/users/{}/role", ordinary.id);
    let (status, _) = support::request(
        &f.router,
        "POST",
        "/api/v1/admin/applications",
        Some(json!({"name":"test"})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for caller in [&admin, &ordinary] {
        caller
            .call("POST", "/admin/applications", json!({"name":"test"}), 403)
            .await;
    }
    f.operator_write(
        UserRole::Admin,
        "PATCH",
        &path,
        json!({"role":"admin"}),
        403,
    )
    .await;
    f.operator_write(
        UserRole::SuperAdmin,
        "PATCH",
        &path,
        json!({"role":"super_admin"}),
        403,
    )
    .await;
    f.operator_write(
        UserRole::Admin,
        "PATCH",
        &format!("/admin/users/{}/status", root.id),
        json!({"is_active":false}),
        403,
    )
    .await;
    f.operator_write(
        UserRole::Admin,
        "PATCH",
        &format!("/admin/users/{}/role", root.id),
        json!({"role":"user"}),
        403,
    )
    .await;
    f.operator_write(
        UserRole::Admin,
        "PUT",
        "/admin/roles/super_admin/permissions",
        json!({"expected_version":Uuid::new_v4(),"permissions":[]}),
        403,
    )
    .await;
    f.operator_write(
        UserRole::SuperAdmin,
        "PATCH",
        &path,
        json!({"role":"admin"}),
        200,
    )
    .await;
    f.users
        .update_active(root.id, UserRole::SuperAdmin, false)
        .await
        .unwrap();
    root.call("POST", "/admin/applications", json!({"name":"test"}), 401)
        .await;
}

#[tokio::test]
async fn withdrawing_delegation_wins_against_a_concurrent_grant() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let root = f.client(UserRole::SuperAdmin).await;
    let manager = f.client(UserRole::User).await;
    let member = f.client(UserRole::User).await;
    let app = root.create("/admin/applications").await;
    let team = root
        .create(&format!("/admin/applications/{app}/teams"))
        .await;
    let scope = format!("/applications/{app}/teams/{team}");
    enroll(&f, &scope, &manager, "manager").await;
    enroll(&f, &scope, &member, "member").await;
    let assignments = format!("/admin{scope}/managers/{}/assignments", manager.id);
    f.operator_write(
        UserRole::SuperAdmin,
        "PUT",
        &assignments,
        json!({"user_ids":[member.id]}),
        204,
    )
    .await;

    let grant_path = format!("/api/v1{scope}/members/{}/access", member.id);
    let ((status, _), _) = tokio::join!(
        support::request(
            &manager.router,
            "PUT",
            &grant_path,
            Some(json!({"role":"approver","proof":{"password":support::DEFAULT_PASSWORD}})),
            Some(&manager.token)
        ),
        f.operator_write(
            UserRole::SuperAdmin,
            "PUT",
            &assignments,
            json!({"user_ids":[]}),
            204
        )
    );
    // The grant can commit before the withdrawal or be refused after it.
    assert!(matches!(
        status,
        StatusCode::NO_CONTENT | StatusCode::FORBIDDEN
    ));
    member.check(&scope, "payments:approve", 403).await;
    f.operator_write(
        UserRole::SuperAdmin,
        "PUT",
        &assignments,
        json!({"user_ids":[member.id]}),
        204,
    )
    .await;
    member.check(&scope, "payments:read", 403).await;
}

#[tokio::test]
async fn scoped_changes_require_current_proof_and_matching_authority() {
    let Some(f) = Fixture::new().await else {
        return;
    };
    let root = f.client(UserRole::SuperAdmin).await;
    let manager = f.client(UserRole::User).await;
    let member = f.client(UserRole::User).await;
    let app = root.create("/admin/applications").await;
    let team = root
        .create(&format!("/admin/applications/{app}/teams"))
        .await;
    let scope = format!("/applications/{app}/teams/{team}");
    let team_members = format!("/admin{scope}/members");
    let assignments = format!("/admin{scope}/managers/{}/assignments", manager.id);
    let access = format!("{scope}/members/{}/access", member.id);
    let batch = format!("{scope}/members/access");
    let select = json!({"user_ids":[member.id]});
    for (path, payload) in [
        (
            format!("{team_members}/{}", member.id),
            json!({"membership":"member"}),
        ),
        (
            team_members.clone(),
            json!({"membership":"member","user_ids":[member.id]}),
        ),
        (assignments.clone(), select.clone()),
    ] {
        root.call("PUT", &path, payload, 400).await;
    }
    manager
        .call("PUT", &access, json!({"role":"viewer"}), 400)
        .await;
    manager
        .call(
            "PUT",
            &batch,
            json!({"role":"viewer","user_ids":[member.id]}),
            400,
        )
        .await;
    for invalid in [Vec::new(), (0..101).map(|_| Uuid::new_v4()).collect()] {
        manager
            .grant(&batch, json!({"role":"viewer","user_ids":invalid}), 422)
            .await;
    }
    f.operator_write(
        UserRole::SuperAdmin,
        "PUT",
        &team_members,
        json!({"membership":"member","user_ids":[member.id,Uuid::new_v4()]}),
        422,
    )
    .await;
    assert_eq!(
        root.call("GET", &format!("{scope}/members"), Value::Null, 200)
            .await,
        json!([])
    );
    enroll(&f, &scope, &manager, "manager").await;
    enroll(&f, &scope, &member, "member").await;
    manager.grant(&assignments, select.clone(), 403).await;
    f.operator_write(UserRole::SuperAdmin, "PUT", &assignments, select, 204)
        .await;
    manager
        .call(
            "PUT",
            &access,
            json!({"role":"viewer","proof":{"password":"incorrect"}}),
            401,
        )
        .await;
    for wrong in [
        format!("/applications/{}/teams/{team}", Uuid::new_v4()),
        format!("/applications/{app}/teams/{}", Uuid::new_v4()),
    ] {
        manager
            .grant(
                &format!("{wrong}/members/{}/access", member.id),
                json!({"role":"viewer"}),
                403,
            )
            .await;
    }
    manager
        .grant(
            &batch,
            json!({"role":"viewer","user_ids":[member.id,member.id]}),
            422,
        )
        .await;
    member.check(&scope, "payments:read", 403).await;
    // The five attempts with valid input shapes exhausted the shared budget.
    manager.grant(&access, json!({"role":"viewer"}), 429).await;
}
