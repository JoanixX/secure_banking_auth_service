use std::{
    net::{Ipv4Addr, SocketAddr},
    str::FromStr,
};

use async_trait::async_trait;
use axum::extract::{ConnectInfo, FromRequest, Request};
use serde::{de::DeserializeOwned, Deserialize};
use validator::Validate;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use uuid::Uuid;

use crate::api::dtos::admin::{
    ListUsersQuery, ReplacePermissionsRequest, RevokeSessionsRequest, RoleGrantsResponse,
    SessionResponse, UpdateRoleRequest, UpdateStatusRequest,
};
use crate::api::dtos::auth::UserResponse;
use crate::api::error::{ApiError, ApiResult};
use crate::api::extract::{ApiPath, ApiQuery, AuthenticatedUser};
use crate::api::state::AppState;
use crate::core::error::ServiceError;
use crate::domain::permission::Permission;
use crate::domain::user::UserRole;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    password: String,
    totp: Option<String>,
}

#[derive(Deserialize)]
struct Write<T> {
    proof: Proof,
    #[serde(flatten)]
    change: T,
}

/// A new proof is required in the same request as each write. No time-based
/// elevation or reusable grant is attached to the bearer token.
pub(super) struct Confirmed<T>(AuthenticatedUser, T);

#[async_trait]
impl<T: DeserializeOwned + Validate + Send> FromRequest<AppState> for Confirmed<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &AppState) -> ApiResult<Self> {
        let caller = req
            .extensions()
            .get::<AuthenticatedUser>()
            .cloned()
            .ok_or(ServiceError::AccessDenied)?;
        let peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|p| p.0.ip())
            .unwrap_or(Ipv4Addr::UNSPECIFIED.into());
        // Do not reflect rejected JSON values containing operator secrets.
        let Json(Write { proof, change }) = Json::<Write<T>>::from_request(req, state)
            .await
            .map_err(|_| {
                ApiError::BadRequest("Expected a change and fresh operator proof".into())
            })?;
        change
            .validate()
            .map_err(|_| ServiceError::Validation("invalid change".into()))?;
        let user = state
            .auth
            .step_up(caller.user_id, &proof.password, proof.totp.as_deref(), peer)
            .await?;
        if user.role != caller.role || user.security_epoch != caller.claims.security_epoch {
            return Err(ServiceError::TokenRevoked.into());
        }
        Ok(Self(caller, change))
    }
}

pub async fn list_users(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<ListUsersQuery>,
) -> ApiResult<Json<Vec<UserResponse>>> {
    let users = state
        .admin
        .list_users(query.limit.unwrap_or(50), query.offset.unwrap_or(0))
        .await?;

    Ok(Json(users.into_iter().map(UserResponse::from).collect()))
}

pub async fn get_user(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> ApiResult<Json<UserResponse>> {
    let user = state.admin.get_user(id).await?;

    Ok(Json(user.into()))
}

pub(super) async fn update_role(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
    Confirmed(caller, payload): Confirmed<UpdateRoleRequest>,
) -> ApiResult<Json<UserResponse>> {
    let user = state
        .admin
        .set_role(caller.into(), id, payload.role)
        .await?;

    Ok(Json(user.into()))
}

pub(super) async fn update_status(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
    Confirmed(caller, payload): Confirmed<UpdateStatusRequest>,
) -> ApiResult<Json<UserResponse>> {
    let user = state
        .admin
        .set_active(caller.into(), id, payload.is_active)
        .await?;

    Ok(Json(user.into()))
}

pub async fn list_sessions(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> ApiResult<Json<Vec<SessionResponse>>> {
    let sessions = state.admin.list_sessions(id).await?;

    Ok(Json(
        sessions.into_iter().map(SessionResponse::from).collect(),
    ))
}

pub(super) async fn revoke_sessions(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
    Confirmed(caller, _): Confirmed<RevokeSessionsRequest>,
) -> ApiResult<StatusCode> {
    state.admin.revoke_sessions(caller.user_id, id).await?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_role_grants(
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<RoleGrantsResponse>>> {
    let grants = state.admin.grants().await?;

    let responses = UserRole::ALL
        .into_iter()
        .map(|role| RoleGrantsResponse {
            role,
            permissions: grants
                .iter()
                .filter(|(granted_role, _)| *granted_role == role)
                .map(|(_, permission)| permission.to_string())
                .collect(),
        })
        .collect();

    Ok(Json(responses))
}

pub(super) async fn replace_role_permissions(
    State(state): State<AppState>,
    ApiPath(role): ApiPath<String>,
    Confirmed(caller, payload): Confirmed<ReplacePermissionsRequest>,
) -> ApiResult<StatusCode> {
    let role = UserRole::from_str(&role)
        .map_err(|error| ApiError::from(ServiceError::Validation(error.to_string())))?;

    // Unknown permission names are rejected rather than dropped: silently
    // accepting a typo would report success while granting less than the
    // operator asked for.
    let permissions = payload
        .permissions
        .iter()
        .map(|name| {
            Permission::from_str(name)
                .map_err(|error| ApiError::from(ServiceError::Validation(error.to_string())))
        })
        .collect::<Result<Vec<_>, _>>()?;

    state
        .admin
        .set_role_permissions(caller.user_id, role, &permissions)
        .await?;

    Ok(StatusCode::NO_CONTENT)
}
