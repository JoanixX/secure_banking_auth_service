//! Credential changes require fresh account proof in addition to a live
//! browser session. The challenge carries that proof across the device prompt.
use std::net::{Ipv4Addr, SocketAddr};

use axum::{
    extract::{ConnectInfo, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{error, Browser};
use crate::{
    api::{
        error::{ApiError, ApiResult},
        extract::{ApiPath, AuthenticatedUser},
        state::AppState,
    },
    core::error::ServiceError,
    domain::{permission::Permission, user::UserRole},
    guard,
    infra::passkeys::{Failure, Owner, LIMIT},
};

pub(super) fn routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/passkeys", get(list))
        .route("/passkeys/register/start", post(start))
        .route("/passkeys/register/finish", post(finish))
        .route("/passkeys/:id/revoke", post(revoke))
        .route_layer(guard!(state, Permission::ProfileRead))
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Proof(error) => return ApiError::from(error).into_response(),
            Self::InvalidLabel => (StatusCode::BAD_REQUEST, "invalid_label"),
            Self::Invalid => (StatusCode::BAD_REQUEST, "invalid_registration"),
            Self::Conflict => (StatusCode::CONFLICT, "passkey_conflict"),
            Self::SignedOut => (StatusCode::UNAUTHORIZED, "signed_out"),
            Self::NotFound => (StatusCode::NOT_FOUND, "passkey_not_found"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "passkeys_unavailable"),
        };
        error(status, code)
    }
}

fn owner(caller: &AuthenticatedUser, browser: Browser) -> Owner {
    Owner {
        user: caller.user_id,
        session: browser.id,
        epoch: caller.claims.security_epoch,
        role: caller.role,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    password: String,
    totp: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    label: String,
    proof: Proof,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Finish {
    transaction: Uuid,
    credential: Value,
}

async fn verify(
    state: &AppState,
    owner: Owner,
    proof: Proof,
    peer: Option<ConnectInfo<SocketAddr>>,
) -> Result<String, Failure> {
    let ip = peer
        .map(|p| p.0.ip())
        .unwrap_or(Ipv4Addr::UNSPECIFIED.into());
    let user = state
        .auth
        .step_up(owner.user, &proof.password, proof.totp.as_deref(), ip)
        .await
        .map_err(Failure::Proof)?;
    if user.role != owner.role || user.security_epoch != owner.epoch {
        return Err(Failure::SignedOut);
    }
    Ok(user.email)
}

async fn list(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
) -> Result<Json<Value>, Failure> {
    let Some(store) = state.passkeys.as_ref() else {
        return Ok(Json(json!({"enabled":false,"passkeys":[]})));
    };
    let keys = store.list(caller.user_id).await?;
    Ok(Json(json!({"enabled":true,"passkeys":keys,"limit":LIMIT})))
}

async fn start(
    State(state): State<AppState>,
    Extension(browser): Extension<Browser>,
    caller: AuthenticatedUser,
    peer: Option<ConnectInfo<SocketAddr>>,
    Json(input): Json<Start>,
) -> Result<Json<Value>, Failure> {
    let store = state.passkeys.as_ref().ok_or(Failure::Unavailable)?;
    let label = input.label.trim();
    if !(1..=64).contains(&label.chars().count()) || label.chars().any(char::is_control) {
        return Err(Failure::InvalidLabel);
    }
    let owner = owner(&caller, browser);
    let email = verify(&state, owner, input.proof, peer).await?;
    store.start(owner, &email, label.to_owned()).await.map(Json)
}

async fn finish(
    State(state): State<AppState>,
    Extension(browser): Extension<Browser>,
    caller: AuthenticatedUser,
    Json(input): Json<Finish>,
) -> Result<Response, Failure> {
    let store = state.passkeys.as_ref().ok_or(Failure::Unavailable)?;
    let summary = store
        .finish(owner(&caller, browser), input.transaction, input.credential)
        .await?;
    Ok((StatusCode::CREATED, Json(summary)).into_response())
}

async fn revoke(
    State(state): State<AppState>,
    Extension(browser): Extension<Browser>,
    caller: AuthenticatedUser,
    peer: Option<ConnectInfo<SocketAddr>>,
    ApiPath(id): ApiPath<Uuid>,
    Json(proof): Json<Proof>,
) -> Result<StatusCode, Failure> {
    let store = state.passkeys.as_ref().ok_or(Failure::Unavailable)?;
    let owner = owner(&caller, browser);
    verify(&state, owner, proof, peer).await?;
    store.revoke(owner, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn start_revocation(
    State(state): State<AppState>,
    Extension(browser): Extension<Browser>,
    caller: AuthenticatedUser,
    peer: Option<ConnectInfo<SocketAddr>>,
    ApiPath(target): ApiPath<Uuid>,
) -> ApiResult<Json<Value>> {
    if caller.user_id == target || state.admin.get_user(target).await?.role == UserRole::SuperAdmin
    {
        return Err(ServiceError::AccessDenied.into());
    }
    let store = state
        .passkeys
        .as_ref()
        .ok_or(ServiceError::LoginUnavailable)?;
    let ip = peer
        .map(|p| p.0.ip())
        .unwrap_or(Ipv4Addr::UNSPECIFIED.into());
    Ok(Json(
        store
            .begin_revocation(
                owner(&caller, browser),
                target,
                ip,
                &state.config.jwt_secret,
            )
            .await?,
    ))
}

pub(super) async fn revoke_sessions(
    State(state): State<AppState>,
    Extension(browser): Extension<Browser>,
    caller: AuthenticatedUser,
    ApiPath(target): ApiPath<Uuid>,
    Json(input): Json<Finish>,
) -> ApiResult<StatusCode> {
    let store = state
        .passkeys
        .as_ref()
        .ok_or(ServiceError::LoginUnavailable)?;
    store
        .revoke_sessions(
            owner(&caller, browser),
            target,
            input.transaction,
            input.credential,
        )
        .await?;
    // The durable withdrawal has committed. Report success only after
    // short-lived access tokens have been invalidated in Redis as well.
    state.auth.invalidate_issued_tokens(target).await?;
    Ok(StatusCode::NO_CONTENT)
}
