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
        let state = build_state(support::test_config(15), pool.clone(), redis);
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
        use secure_auth_service::infra::security::{hashing, totp::TotpStore};
        let user = User::new(
            format!("{}@bank.example", Uuid::new_v4()),
            hashing::hash_password(support::DEFAULT_PASSWORD).unwrap(),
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
            String::new(),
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

async fn enroll(root: &Client, scope: &str, user: &Client, membership: &str) {
    root.call(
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
    enroll(&root, &scope, &manager, "manager").await;

    let mut members = Vec::new();
    for _ in 0..17 {
        let member = f.client(UserRole::User).await;
        enroll(&root, &scope, &member, "member").await;
        members.push(member);
    }
    let ids: Vec<_> = members.iter().take(5).map(|m| m.id).collect();
    let selection = json!({"user_ids": ids});
    manager
        .call("PUT", &assignments, selection.clone(), 403)
        .await;
    root.call("PUT", &assignments, selection.clone(), 204).await;
    let roster = manager
        .call("GET", &format!("{scope}/members"), Value::Null, 200)
        .await;
    assert_eq!(roster.as_array().unwrap().len(), 5);
    for row in roster.as_array().unwrap() {
        assert!(ids.iter().any(|id| row["user_id"] == json!(id)));
    }

    for (i, member) in members.iter().enumerate() {
        let path = format!("{scope}/members/{}/access", member.id);
        manager
            .call(
                "PUT",
                &path,
                json!({"role":"viewer"}),
                if i < 5 { 204 } else { 403 },
            )
            .await;
        member
            .check(&scope, "payments:read", if i < 5 { 204 } else { 403 })
            .await;
        member.check(&scope, "payments:approve", 403).await;
    }

    let target = &members[0];
    let path = format!("{scope}/members/{}/access", target.id);
    manager
        .call("PUT", &path, json!({"role":"approver"}), 204)
        .await;
    root.call("PUT", &assignments, selection, 204).await;
    target.check(&scope, "payments:approve", 204).await;
    let mine = target.call("GET", "/me/access", Value::Null, 200).await;
    assert_eq!(mine[0]["access_role"], "approver");
    for wrong in [
        format!("/applications/{other}/teams/{team}"),
        format!("/applications/{app}/teams/{another}"),
    ] {
        target.check(&wrong, "payments:approve", 403).await;
        manager
            .call(
                "PUT",
                &format!("{wrong}/members/{}/access", target.id),
                json!({"role":"viewer"}),
                403,
            )
            .await;
    }
    manager
        .call("PUT", &path, json!({"role":"none"}), 204)
        .await;
    target.check(&scope, "payments:read", 403).await;
    manager
        .call("PUT", &path, json!({"role":"viewer"}), 204)
        .await;
    root.call("PUT", &assignments, json!({"user_ids":[]}), 204)
        .await;
    target.check(&scope, "payments:read", 403).await;
    manager
        .call("PUT", &path, json!({"role":"viewer"}), 403)
        .await;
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
        enroll(&root, &scope, manager, "manager").await;
    }
    for person in [&member, &other] {
        enroll(&root, &scope, person, "member").await;
    }
    root.call(
        "PUT",
        &assignments(first.id),
        json!({"user_ids":[member.id]}),
        204,
    )
    .await;
    root.call(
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
        root.call(
            "PUT",
            &assignments(first.id),
            json!({"user_ids":invalid}),
            422,
        )
        .await;
    }
    first
        .call("PUT", &access, json!({"role":"approver"}), 204)
        .await;
    second
        .call("PUT", &access, json!({"role":"viewer"}), 403)
        .await;
    member
        .call("GET", &format!("{scope}/members"), Value::Null, 403)
        .await;
    first
        .call(
            "PUT",
            &format!("{scope}/members/{}/access", first.id),
            json!({"role":"approver"}),
            403,
        )
        .await;
    first
        .call("PUT", &access, json!({"role":"admin"}), 400)
        .await;
    enroll(&root, &scope, &first, "manager").await;
    member.check(&scope, "payments:approve", 204).await;
    enroll(&root, &scope, &first, "absent").await;
    member.check(&scope, "payments:approve", 403).await;
    first
        .call("PUT", &access, json!({"role":"viewer"}), 403)
        .await;
    enroll(&root, &scope, &first, "manager").await;
    root.call(
        "PUT",
        &assignments(first.id),
        json!({"user_ids":[member.id]}),
        204,
    )
    .await;
    first
        .call("PUT", &access, json!({"role":"viewer"}), 204)
        .await;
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
        json!({"permissions":[]}),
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
    enroll(&root, &scope, &manager, "manager").await;
    enroll(&root, &scope, &member, "member").await;
    let assignments = format!("/admin{scope}/managers/{}/assignments", manager.id);
    root.call("PUT", &assignments, json!({"user_ids":[member.id]}), 204)
        .await;

    let grant_path = format!("/api/v1{scope}/members/{}/access", member.id);
    let ((status, _), _) = tokio::join!(
        support::request(
            &manager.router,
            "PUT",
            &grant_path,
            Some(json!({"role":"approver"})),
            Some(&manager.token)
        ),
        root.call("PUT", &assignments, json!({"user_ids":[]}), 204)
    );
    // The grant can commit before the withdrawal or be refused after it.
    assert!(matches!(
        status,
        StatusCode::NO_CONTENT | StatusCode::FORBIDDEN
    ));
    member.check(&scope, "payments:approve", 403).await;
    root.call("PUT", &assignments, json!({"user_ids":[member.id]}), 204)
        .await;
    member.check(&scope, "payments:read", 403).await;
}
