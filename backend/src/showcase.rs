//! Standalone public surface for a dedicated, disposable portfolio database.
//! The identity router runs in-process. Visitors can only select fixed scripts.
use std::{sync::Arc, time::Instant};

use anyhow::{ensure, Context, Result};
use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{header, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::sync::Semaphore;
use tower::ServiceExt;
use uuid::Uuid;

use crate::{
    api::{routes::build_router, state::AppState},
    core::ports::UserRepository,
    domain::user::{User, UserRole},
    infra::{repo::user_repo::PgUserRepository, security::hashing},
};

#[derive(Clone)]
struct Lab {
    api: Router,
    pool: PgPool,
    slots: Arc<Semaphore>,
    attempts: Arc<tokio::sync::Mutex<Vec<Instant>>>,
}

pub fn router(state: AppState, pool: PgPool) -> Router {
    Router::new()
        .route("/health", get(|| async { Json(json!({"status":"ok"})) }))
        .route(
            "/demo/replay",
            post(|State(lab): State<Lab>| run(lab, true)),
        )
        .route(
            "/demo/logout",
            post(|State(lab): State<Lab>| run(lab, false)),
        )
        .with_state(Lab {
            api: build_router(state),
            pool,
            slots: Arc::new(Semaphore::new(2)),
            attempts: Arc::default(),
        })
}

#[derive(Serialize)]
struct Step {
    path: &'static str,
    status: u16,
    elapsed_ms: u128,
}

struct Trace {
    api: Router,
    steps: Vec<Step>,
}

impl Trace {
    async fn call(
        &mut self,
        path: &'static str,
        body: Option<Value>,
        token: Option<&str>,
        expected: u16,
        code: Option<&str>,
    ) -> Result<Value> {
        let mut req = Request::builder().uri(format!("/api/v1{path}"));
        if let Some(token) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(data) => {
                req = req
                    .method("POST")
                    .header(header::CONTENT_TYPE, "application/json");
                Body::from(data.to_string())
            }
            None => Body::empty(),
        };
        let started = Instant::now();
        let result = self.api.clone().oneshot(req.body(body)?).await?;
        let status = result.status().as_u16();
        let bytes = to_bytes(result.into_body(), 65536).await?;
        let data = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)?
        };
        ensure!(
            status == expected && data["error"].as_str() == code,
            "unexpected response"
        );
        self.steps.push(Step {
            path,
            status,
            elapsed_ms: started.elapsed().as_millis(),
        });
        Ok(data)
    }

    async fn execute(&mut self, user: &User, password: &str, replay: bool) -> Result<()> {
        let login = self
            .call(
                "/auth/login",
                Some(json!({"email":user.email,"password":password})),
                None,
                200,
                None,
            )
            .await?;
        let token = login["access_token"]
            .as_str()
            .context("missing access token")?;
        self.call("/me", None, Some(token), 200, None).await?;
        self.call(
            "/admin/users",
            None,
            Some(token),
            403,
            Some("permission_denied"),
        )
        .await?;
        let refresh = json!({"refresh_token":login["refresh_token"]});
        let next = self
            .call("/auth/refresh", Some(refresh.clone()), None, 200, None)
            .await?;
        let access = next["access_token"].as_str().context("missing successor")?;
        if replay {
            self.call(
                "/auth/refresh",
                Some(refresh),
                None,
                401,
                Some("refresh_token_reuse_detected"),
            )
            .await?;
        } else {
            self.call(
                "/auth/logout",
                Some(json!({"refresh_token":next["refresh_token"]})),
                Some(access),
                204,
                None,
            )
            .await?;
        }
        self.call("/me", None, Some(access), 401, Some("token_revoked"))
            .await?;
        Ok(())
    }
}

async fn run(lab: Lab, replay: bool) -> Response {
    let Ok(permit) = lab.slots.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    // Cap expensive fixture generation even before the shared Redis login check.
    {
        let mut attempts = lab.attempts.lock().await;
        attempts.retain(|t| t.elapsed().as_secs() < 60);
        if attempts.len() >= 12 {
            return (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "60")]).into_response();
        }
        attempts.push(Instant::now());
    }
    // Finish cleanup even if the visitor closes the tab.
    let task = tokio::spawn(async move {
        let _permit = permit;
        let password = Uuid::new_v4().to_string();
        let raw = password.clone();
        let hash = tokio::task::spawn_blocking(move || hashing::hash_password(&raw)).await??;
        let user = User::new(
            format!("{}@demo.invalid", Uuid::new_v4()),
            hash,
            UserRole::User,
        );
        PgUserRepository::new(lab.pool.clone())
            .create(&user)
            .await?;
        let mut trace = Trace {
            api: lab.api,
            steps: Vec::new(),
        };
        let result = trace.execute(&user, &password, replay).await;
        sqlx::query("DELETE FROM users WHERE id=$1 AND email=$2")
            .bind(user.id)
            .bind(&user.email)
            .execute(&lab.pool)
            .await?;
        result?;
        Ok::<_, anyhow::Error>(trace.steps)
    });
    match task.await {
        Ok(Ok(steps)) => ([(header::CACHE_CONTROL, "no-store")], Json(steps)).into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
