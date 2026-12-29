use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::{ConnectInfo, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;
use validator::Validate;

use crate::api::error::ApiResult;
use crate::api::extract::{ApiPath, AuthenticatedUser, ValidatedJson};
use crate::api::state::AppState;
use crate::core::error::ServiceError;
use crate::domain::incident::{Decision, Incident};
use crate::domain::user::User;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/incidents", post(report))
        .route("/incidents/:id", get(view))
        .route("/incidents/:id/decisions", post(decide))
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct Proof {
    #[validate(length(min = 1, max = 1024))]
    password: String,
    totp: Option<String>,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct Report {
    team_id: Uuid,
    subject_id: Uuid,
    evidence_id: Uuid,
    #[validate]
    proof: Proof,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct Review {
    action: Decision,
    review_id: Option<Uuid>,
    #[validate]
    proof: Proof,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct Recovery {
    #[validate(length(equal = 64))]
    recovery_code: String,
    #[validate(length(min = 12, max = 1024))]
    new_password: String,
}

async fn verify(
    state: &AppState,
    caller: AuthenticatedUser,
    proof: Proof,
    peer: Option<ConnectInfo<SocketAddr>>,
) -> ApiResult<User> {
    let ip = peer
        .map(|p| p.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let actor = state
        .auth
        .step_up(caller.user_id, &proof.password, proof.totp.as_deref(), ip)
        .await?;
    if actor.role != caller.role
        || actor.security_epoch != caller.claims.security_epoch
        || actor.token_version != caller.claims.ver
    {
        return Err(ServiceError::TokenRevoked.into());
    }
    Ok(actor)
}

async fn report(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    peer: Option<ConnectInfo<SocketAddr>>,
    ValidatedJson(input): ValidatedJson<Report>,
) -> ApiResult<impl IntoResponse> {
    let actor = verify(&state, caller, input.proof, peer).await?;
    let id = state
        .incidents
        .report(&actor, input.team_id, input.subject_id, input.evidence_id)
        .await?;
    Ok((StatusCode::CREATED, Json(json!({"id":id}))))
}

async fn view(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(id): ApiPath<Uuid>,
) -> ApiResult<Json<Incident>> {
    Ok(Json(state.incidents.view(caller.user_id, id).await?))
}

async fn decide(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(id): ApiPath<Uuid>,
    peer: Option<ConnectInfo<SocketAddr>>,
    ValidatedJson(input): ValidatedJson<Review>,
) -> ApiResult<impl IntoResponse> {
    let actor = verify(&state, caller, input.proof, peer).await?;
    let code = state
        .incidents
        .decide(&actor, id, input.action, input.review_id)
        .await?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"recovery_code":code})),
    ))
}

pub async fn recover(
    State(state): State<AppState>,
    ValidatedJson(input): ValidatedJson<Recovery>,
) -> ApiResult<StatusCode> {
    state
        .incidents
        .recover(&input.recovery_code, input.new_password)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
