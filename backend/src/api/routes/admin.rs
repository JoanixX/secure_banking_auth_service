use std::str::FromStr;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use uuid::Uuid;

use crate::api::dtos::admin::{
    ListUsersQuery, ReplacePermissionsRequest, RoleGrantsResponse, SessionResponse,
    UpdateRoleRequest, UpdateStatusRequest,
};
use crate::api::dtos::auth::UserResponse;
use crate::api::error::{ApiError, ApiResult};
use crate::api::extract::{ApiPath, ApiQuery, AuthenticatedUser, ValidatedJson};
use crate::api::state::AppState;
use crate::core::error::ServiceError;
use crate::domain::permission::Permission;
use crate::domain::user::UserRole;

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

pub async fn update_role(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(id): ApiPath<Uuid>,
    ValidatedJson(payload): ValidatedJson<UpdateRoleRequest>,
) -> ApiResult<Json<UserResponse>> {
    let user = state
        .admin
        .set_role(caller.user_id, id, payload.role)
        .await?;

    Ok(Json(user.into()))
}

pub async fn update_status(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(id): ApiPath<Uuid>,
    ValidatedJson(payload): ValidatedJson<UpdateStatusRequest>,
) -> ApiResult<Json<UserResponse>> {
    let user = state
        .admin
        .set_active(caller.user_id, id, payload.is_active)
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

pub async fn revoke_sessions(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(id): ApiPath<Uuid>,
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

pub async fn replace_role_permissions(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(role): ApiPath<String>,
    ValidatedJson(payload): ValidatedJson<ReplacePermissionsRequest>,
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
