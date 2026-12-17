mod support;
use axum::Router;
use secure_auth_service::{
    api::routes::build_router,
    build_state,
    core::ports::{incidents::IncidentRepository, UserRepository},
    domain::{
        incident::Decision,
        user::{User, UserRole},
    },
    infra::{
        self,
        repo::{incident_repo::PgIncidents, user_repo::PgUserRepository},
        security::hashing,
    },
    showcase,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::{Duration, Instant};
use support::{request, DEFAULT_PASSWORD};
use uuid::Uuid;

struct Lab {
    pool: PgPool,
    router: Router,
    other: Router,
    store: PgIncidents,
    team: Uuid,
    subject: User,
    manager: User,
    voters: Vec<User>,
    tokens: Value,
}

async fn services() -> Option<(PgPool, redis::Client)> {
    let (Ok(db), Ok(cache)) = (
        std::env::var("TEST_DATABASE_URL"),
        std::env::var("TEST_REDIS_URL"),
    ) else {
        assert!(std::env::var_os("REQUIRE_INTEGRATION_TESTS").is_none());
        return None;
    };
    let pool = infra::db::connect(&db, 8).await.unwrap();
    infra::db::run_migrations(&pool).await.unwrap();
    Some((pool, infra::cache::connect(&cache).unwrap()))
}

impl Lab {
    async fn new() -> Option<Self> {
        let (pool, redis) = services().await?;
        let mut config = support::test_config(15);
        config.jwt_secret = Uuid::new_v4().to_string();
        let state = build_state(config.clone(), pool.clone(), redis.clone());
        let other = build_router(build_state(config, pool.clone(), redis));
        let router = build_router(state);
        let team = Uuid::new_v4();
        sqlx::query("INSERT INTO applications VALUES ($1,$2)")
            .bind(team)
            .bind(team.to_string())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO teams VALUES ($1,$1,'operations')")
            .bind(team)
            .execute(&pool)
            .await
            .unwrap();
        let users = PgUserRepository::new(pool.clone());
        let password = hashing::hash_password(DEFAULT_PASSWORD).unwrap();
        let mut members = Vec::new();
        for n in 0..6 {
            let u = User::new(
                format!("{}@bank.example", Uuid::new_v4()),
                password.clone(),
                UserRole::User,
            );
            users.create(&u).await.unwrap();
            sqlx::query("INSERT INTO team_members(team_id,user_id,is_manager) VALUES ($1,$2,$3)")
                .bind(team)
                .bind(u.id)
                .bind(n == 5)
                .execute(&pool)
                .await
                .unwrap();
            if n < 4 {
                sqlx::query("INSERT INTO refresh_tokens(id,user_id,family_id,token_hash,issued_at,expires_at)
                VALUES ($1,$2,$1,$3,now()-interval '2 minutes',now()+interval '1 hour')")
                .bind(Uuid::new_v4()).bind(u.id).bind(Uuid::new_v4().to_string()).execute(&pool).await.unwrap();
            }
            members.push(u);
        }
        let manager = members.pop().unwrap();
        let subject = members.pop().unwrap();
        sqlx::query(
            "INSERT INTO team_assignments(team_id,manager_id,subject_id) VALUES ($1,$2,$3)",
        )
        .bind(team)
        .bind(manager.id)
        .bind(subject.id)
        .execute(&pool)
        .await
        .unwrap();
        let (status, tokens) = request(
            &router,
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email":subject.email,"password":DEFAULT_PASSWORD})),
            None,
        )
        .await;
        assert_eq!(status, 200);
        Some(Self {
            router,
            other,
            team,
            manager,
            subject,
            voters: members,
            store: PgIncidents(pool.clone()),
            pool,
            tokens,
        })
    }

    async fn report(&self) -> Uuid {
        self.store
            .report(&self.voters[0], self.team, self.subject.id, Uuid::new_v4())
            .await
            .unwrap()
    }

    async fn access(&self) -> u16 {
        request(
            &self.other,
            "GET",
            "/api/v1/me",
            None,
            Some(&support::access_token(&self.tokens)),
        )
        .await
        .0
        .as_u16()
    }
}

#[tokio::test]
async fn strict_quorum_suspends_once_across_instances_and_recovery_requires_new_credentials() {
    let Some(l) = Lab::new().await else { return };
    let id = l.report().await;
    let vote = |i: usize| l.store.decide(&l.voters[i], id, Decision::Vote, None);
    assert!(vote(0).await.is_err());
    sqlx::query("UPDATE incidents SET deadline=now()-interval '1 second' WHERE id=$1")
        .bind(id)
        .execute(&l.pool)
        .await
        .unwrap();
    let case = l.store.view(l.manager.id, id).await.unwrap();
    assert_eq!(case.eligible, 4);
    assert!(l
        .store
        .decide(&l.manager, id, Decision::Vote, None)
        .await
        .is_err());
    assert!(l
        .store
        .decide(&l.subject, id, Decision::Vote, None)
        .await
        .is_err());
    vote(0).await.unwrap();
    assert!(vote(0).await.is_err());
    assert_eq!(l.access().await, 200);
    let start = Instant::now();
    let (a, b) = tokio::join!(vote(1), vote(2));
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(l.access().await, 401);
    eprintln!(
        "Concurrent deciding requests through second router denial: {:?}",
        start.elapsed()
    );
    assert!(start.elapsed() < Duration::from_secs(10));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_audit WHERE incident_id=$1 AND action='suspended'",
    )
    .bind(id)
    .fetch_one(&l.pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
    assert!(
        sqlx::query("DELETE FROM security_audit WHERE incident_id=$1")
            .bind(id)
            .execute(&l.pool)
            .await
            .is_err()
    );
    let emails: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM incident_outbox WHERE incident_id=$1 AND kind='suspended'",
    )
    .bind(id)
    .fetch_one(&l.pool)
    .await
    .unwrap();
    assert_eq!(emails, 2);
    assert!(l
        .store
        .decide(
            &l.manager,
            id,
            Decision::AuthorizeRecovery,
            Some(Uuid::new_v4())
        )
        .await
        .is_err());
    let users = PgUserRepository::new(l.pool.clone());
    assert!(users
        .update_active(l.subject.id, UserRole::User, true)
        .await
        .is_err());
    let root = users
        .create(&User::new(
            format!("{}@bank.example", Uuid::new_v4()),
            String::new(),
            UserRole::SuperAdmin,
        ))
        .await
        .unwrap();
    assert!(l
        .store
        .decide(&root, id, Decision::AuthorizeRecovery, None)
        .await
        .is_err());
    let code = l
        .store
        .decide(&root, id, Decision::AuthorizeRecovery, Some(Uuid::new_v4()))
        .await
        .unwrap()
        .unwrap();
    assert!(l
        .store
        .recover(&code, DEFAULT_PASSWORD.into())
        .await
        .is_err());
    let replacement = Uuid::new_v4().to_string();
    for expected in [204, 401] {
        let (status, _) = request(
            &l.router,
            "POST",
            "/api/v1/auth/recover",
            Some(json!({"recovery_code":code,"new_password":replacement})),
            None,
        )
        .await;
        assert_eq!(status, expected);
    }
    assert_eq!(l.access().await, 401);
    // A password change authenticated before suspension cannot overwrite recovery.
    assert!(users
        .update_password_hash(l.subject.id, "stale", 0)
        .await
        .is_err());
    let (status, _) = request(
        &l.router,
        "POST",
        "/api/v1/auth/refresh",
        Some(json!({"refresh_token":l.tokens["refresh_token"]})),
        None,
    )
    .await;
    assert_eq!(status, 401);
    for (password, expected) in [(DEFAULT_PASSWORD, 401), (replacement.as_str(), 200)] {
        let (status, _) = request(
            &l.router,
            "POST",
            "/api/v1/auth/login",
            Some(json!({"email":l.subject.email,"password":password})),
            None,
        )
        .await;
        assert_eq!(status, expected);
    }
}

#[tokio::test]
async fn replay_requests_manager_review_and_checks_fresh_proof() {
    let Some(l) = Lab::new().await else { return };
    for expected in [200, 401] {
        let (status, _) = request(
            &l.router,
            "POST",
            "/api/v1/auth/refresh",
            Some(json!({"refresh_token":l.tokens["refresh_token"]})),
            None,
        )
        .await;
        assert_eq!(status, expected);
    }
    let id:Uuid=sqlx::query_scalar("SELECT i.id FROM incidents i JOIN incident_outbox o ON o.incident_id=i.id
        WHERE i.subject_id=$1 AND i.status='pending' AND o.recipient=$2 AND o.kind='manager_review'")
        .bind(l.subject.id).bind(l.manager.id.to_string()).fetch_one(&l.pool).await.unwrap();
    let (_, tokens) = request(
        &l.router,
        "POST",
        "/api/v1/auth/login",
        Some(json!({"email":l.manager.email,"password":DEFAULT_PASSWORD})),
        None,
    )
    .await;
    let path = format!("/api/v1/incidents/{id}/decisions");
    for (password, expected) in [("wrong", 401), (DEFAULT_PASSWORD, 200)] {
        let (status, _) = request(
            &l.router,
            "POST",
            &path,
            Some(json!({"action":"suspend","proof":{"password":password}})),
            Some(&support::access_token(&tokens)),
        )
        .await;
        assert_eq!(status, expected);
    }
    assert_eq!(
        l.store.view(l.manager.id, id).await.unwrap().status,
        "suspended"
    );
}

#[tokio::test]
async fn membership_loss_and_expiry_prevent_late_votes() {
    let Some(l) = Lab::new().await else { return };
    let id = l.report().await;
    sqlx::query("UPDATE incidents SET deadline=now()-interval '1 second' WHERE id=$1")
        .bind(id)
        .execute(&l.pool)
        .await
        .unwrap();
    l.store.view(l.manager.id, id).await.unwrap();
    sqlx::query("DELETE FROM team_members WHERE user_id=$1")
        .bind(l.voters[0].id)
        .execute(&l.pool)
        .await
        .unwrap();
    assert!(l
        .store
        .decide(&l.voters[0], id, Decision::Vote, None)
        .await
        .is_err());
    assert_eq!(l.store.view(l.manager.id, id).await.unwrap().eligible, 4);
    sqlx::query("UPDATE incidents SET vote_until=now()-interval '1 second' WHERE id=$1")
        .bind(id)
        .execute(&l.pool)
        .await
        .unwrap();
    assert_eq!(
        l.store.view(l.manager.id, id).await.unwrap().status,
        "expired"
    );
    assert!(l
        .store
        .decide(&l.voters[1], id, Decision::Vote, None)
        .await
        .is_err());
    assert_eq!(l.access().await, 200);
}

#[tokio::test]
async fn public_runner_exposes_only_fixed_traces() {
    let Some((pool, redis)) = services().await else {
        return;
    };
    let mut config = support::test_config(15);
    config.jwt_secret = Uuid::new_v4().to_string();
    let router = showcase::router(build_state(config, pool.clone(), redis), pool);
    for path in [
        "/api/v1/auth/login",
        "/api/v1/incidents",
        "/api/v1/admin/users",
    ] {
        assert_eq!(request(&router, "POST", path, None, None).await.0, 404);
    }
    for path in ["/demo/replay", "/demo/logout"] {
        let (status, result) = request(&router, "POST", path, None, None).await;
        assert_eq!(status, 200);
        assert_eq!(result.as_array().unwrap().len(), 6);
        for step in result.as_array().unwrap() {
            assert_eq!(step.as_object().unwrap().len(), 3);
            assert!(
                step["path"].is_string()
                    && step["elapsed_ms"].is_number()
                    && step["status"].is_number()
            );
        }
        assert_eq!(result[5]["status"], 401);
    }
}

#[tokio::test]
async fn authenticated_report_and_seventeen_member_threshold() {
    let Some(l) = Lab::new().await else { return };
    let mut voters = l.voters.clone();
    for _ in 4..17 {
        let u = User::new(
            format!("{}@bank.example", Uuid::new_v4()),
            l.voters[0].password_hash.clone(),
            UserRole::User,
        );
        PgUserRepository::new(l.pool.clone())
            .create(&u)
            .await
            .unwrap();
        sqlx::query("INSERT INTO team_members(team_id,user_id,is_manager) VALUES ($1,$2,FALSE)")
            .bind(l.team)
            .bind(u.id)
            .execute(&l.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO refresh_tokens(id,user_id,family_id,token_hash,issued_at,expires_at)
            VALUES ($1,$2,$1,$3,now(),now()+interval '1 hour')",
        )
        .bind(Uuid::new_v4())
        .bind(u.id)
        .bind(Uuid::new_v4().to_string())
        .execute(&l.pool)
        .await
        .unwrap();
        voters.push(u);
    }
    let (_, tokens) = request(
        &l.router,
        "POST",
        "/api/v1/auth/login",
        Some(json!({"email":voters[0].email,"password":DEFAULT_PASSWORD})),
        None,
    )
    .await;
    let report = json!({"team_id":l.team,"subject_id":l.subject.id,"evidence_id":Uuid::new_v4(),"proof":{"password":DEFAULT_PASSWORD}});
    let (status, body) = request(
        &l.router,
        "POST",
        "/api/v1/incidents",
        Some(report.clone()),
        Some(&support::access_token(&tokens)),
    )
    .await;
    assert_eq!(status, 201);
    let id: Uuid = serde_json::from_value(body["id"].clone()).unwrap();
    assert_eq!(
        request(
            &l.router,
            "POST",
            "/api/v1/incidents",
            Some(report),
            Some(&support::access_token(&tokens))
        )
        .await
        .0,
        422
    );
    sqlx::query("UPDATE incidents SET deadline=now()-interval '1 second' WHERE id=$1")
        .bind(id)
        .execute(&l.pool)
        .await
        .unwrap();
    assert_eq!(l.store.view(l.manager.id, id).await.unwrap().eligible, 17);
    for voter in &voters[..4] {
        l.store
            .decide(voter, id, Decision::Vote, None)
            .await
            .unwrap();
    }
    assert_eq!(l.access().await, 200);
    l.store
        .decide(&voters[4], id, Decision::Vote, None)
        .await
        .unwrap();
    assert_eq!(l.access().await, 401);
}
