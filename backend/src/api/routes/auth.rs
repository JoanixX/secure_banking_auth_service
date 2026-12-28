use axum::extract::{ConnectInfo, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use uuid::Uuid;

use crate::api::dtos::auth::{
    ChangePasswordRequest, InviteRequest, LoginRequest, LogoutRequest, ProfileResponse,
    RefreshRequest, RegisterRequest, TokenResponse, UserResponse,
};
use crate::api::error::ApiResult;
use crate::api::extract::{ApiPath, AuthenticatedUser, Confirmed, ValidatedJson};
use crate::api::state::AppState;
use crate::domain::session::RevocationReason;

pub(super) async fn invite(
    State(state): State<AppState>,
    Confirmed(caller, payload): Confirmed<InviteRequest>,
) -> ApiResult<impl IntoResponse> {
    let invitation = state.auth.invite(caller.user_id, &payload.email).await?;
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(invitation),
    ))
}

#[derive(serde::Deserialize, validator::Validate)]
#[serde(deny_unknown_fields)]
pub(super) struct CancelInvitation {}

pub(super) async fn revoke_invitation(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
    Confirmed(caller, _): Confirmed<CancelInvitation>,
) -> ApiResult<StatusCode> {
    state.auth.revoke_invitation(caller.user_id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn register(
    State(state): State<AppState>,
    ValidatedJson(payload): ValidatedJson<RegisterRequest>,
) -> ApiResult<(StatusCode, Json<UserResponse>)> {
    let user = state
        .auth
        .register(&payload.email, &payload.password, &payload.invitation_token)
        .await?;

    Ok((StatusCode::CREATED, Json(user.into())))
}

pub async fn login(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    ValidatedJson(payload): ValidatedJson<LoginRequest>,
) -> ApiResult<impl IntoResponse> {
    // Embedded routers without connection metadata share a single bucket.
    let ip = peer
        .map(|addr| addr.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let issued = state
        .auth
        .login(
            &payload.email,
            &payload.password,
            payload.totp.as_deref(),
            ip,
        )
        .await?;

    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(TokenResponse::from(issued)),
    ))
}

pub async fn refresh(
    State(state): State<AppState>,
    ValidatedJson(payload): ValidatedJson<RefreshRequest>,
) -> ApiResult<Json<TokenResponse>> {
    let issued = state.auth.refresh(&payload.refresh_token).await?;

    Ok(Json(issued.into()))
}

pub async fn logout(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ValidatedJson(payload): ValidatedJson<LogoutRequest>,
) -> ApiResult<StatusCode> {
    state
        .auth
        .logout(&caller.claims, payload.refresh_token.as_deref())
        .await?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn logout_all(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
) -> ApiResult<StatusCode> {
    state
        .auth
        .logout_all(caller.user_id, RevocationReason::LogoutAll)
        .await?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn change_password(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ValidatedJson(payload): ValidatedJson<ChangePasswordRequest>,
) -> ApiResult<StatusCode> {
    state
        .auth
        .change_password(
            caller.user_id,
            &payload.current_password,
            &payload.new_password,
        )
        .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// The caller's own profile, plus what their role currently allows.
pub async fn me(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
) -> ApiResult<Json<ProfileResponse>> {
    let user = state.admin.get_user(caller.user_id).await?;

    let mut permissions: Vec<String> = state
        .permissions
        .permissions_for(caller.role)
        .await?
        .iter()
        .map(|permission| permission.to_string())
        .collect();
    permissions.sort();

    Ok(Json(ProfileResponse {
        user: user.into(),
        permissions,
    }))
}
