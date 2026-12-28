//! Scoped authorization uses the authenticated subject and current team data.
//! These routes are mounted inside the shared authentication layer.
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use uuid::Uuid;
use validator::Validate;

use crate::api::error::ApiResult;
use crate::api::extract::{ApiPath, AuthenticatedUser, Confirmed, ValidatedJson};
use crate::api::state::AppState;
use crate::domain::access::{
    AccessRole, Action, Actor, Application, Member, Membership, NamedResource, Scope, TeamAccess,
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/admin/applications",
            get(applications).post(create_application),
        )
        .route(
            "/admin/applications/:application_id/teams",
            post(create_team),
        )
        .route(
            "/admin/applications/:application_id/teams/:team_id/members",
            put(set_memberships),
        )
        .route(
            "/admin/applications/:application_id/teams/:team_id/members/:user_id",
            put(set_membership),
        )
        .route(
            "/admin/applications/:application_id/teams/:team_id/managers/:manager_id/assignments",
            put(replace_assignments),
        )
        .route("/me/access", get(my_access))
        .route(
            "/applications/:application_id/teams/:team_id/members",
            get(members),
        )
        .route(
            "/applications/:application_id/teams/:team_id/members/access",
            put(set_access_batch),
        )
        .route(
            "/applications/:application_id/teams/:team_id/members/:user_id/access",
            put(set_access),
        )
        .route(
            "/applications/:application_id/teams/:team_id/check",
            post(check),
        )
}

impl From<AuthenticatedUser> for Actor {
    fn from(caller: AuthenticatedUser) -> Self {
        Self {
            id: caller.user_id,
            role: caller.role,
        }
    }
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct CreateResource {
    name: String,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct MembershipBatch {
    #[validate(length(min = 1, max = 100))]
    user_ids: Vec<Uuid>,
    membership: Membership,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct AccessBatch {
    #[validate(length(min = 1, max = 100))]
    user_ids: Vec<Uuid>,
    role: AccessRole,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct SetMembership {
    membership: Membership,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct Assignments {
    #[validate(length(max = 100))]
    user_ids: Vec<Uuid>,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct SetAccess {
    role: AccessRole,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct Check {
    permission: Action,
}

async fn applications(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
) -> ApiResult<Json<Vec<Application>>> {
    Ok(Json(state.access.applications(caller.into()).await?))
}

async fn create_application(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ValidatedJson(input): ValidatedJson<CreateResource>,
) -> ApiResult<(StatusCode, Json<NamedResource>)> {
    let resource = state
        .access
        .create_application(caller.into(), &input.name)
        .await?;
    Ok((StatusCode::CREATED, Json(resource)))
}

async fn create_team(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(application): ApiPath<Uuid>,
    ValidatedJson(input): ValidatedJson<CreateResource>,
) -> ApiResult<(StatusCode, Json<NamedResource>)> {
    let team = state
        .access
        .create_team(caller.into(), application, &input.name)
        .await?;
    Ok((StatusCode::CREATED, Json(team)))
}

async fn set_memberships(
    State(state): State<AppState>,
    ApiPath(scope): ApiPath<Scope>,
    Confirmed(caller, input): Confirmed<MembershipBatch>,
) -> ApiResult<StatusCode> {
    state
        .access
        .set_membership(caller.into(), scope, &input.user_ids, input.membership)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_access_batch(
    State(state): State<AppState>,
    ApiPath(scope): ApiPath<Scope>,
    Confirmed(caller, input): Confirmed<AccessBatch>,
) -> ApiResult<StatusCode> {
    state
        .access
        .set_access(caller.into(), scope, &input.user_ids, input.role)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_membership(
    State(state): State<AppState>,
    ApiPath((application_id, team_id, user)): ApiPath<(Uuid, Uuid, Uuid)>,
    Confirmed(caller, input): Confirmed<SetMembership>,
) -> ApiResult<StatusCode> {
    state
        .access
        .set_membership(
            caller.into(),
            Scope {
                application_id,
                team_id,
            },
            &[user],
            input.membership,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn replace_assignments(
    State(state): State<AppState>,
    ApiPath((application_id, team_id, manager)): ApiPath<(Uuid, Uuid, Uuid)>,
    Confirmed(caller, input): Confirmed<Assignments>,
) -> ApiResult<StatusCode> {
    state
        .access
        .replace_assignments(
            caller.into(),
            Scope {
                application_id,
                team_id,
            },
            manager,
            &input.user_ids,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_access(
    State(state): State<AppState>,
    ApiPath((application_id, team_id, user)): ApiPath<(Uuid, Uuid, Uuid)>,
    Confirmed(caller, input): Confirmed<SetAccess>,
) -> ApiResult<StatusCode> {
    state
        .access
        .set_access(
            caller.into(),
            Scope {
                application_id,
                team_id,
            },
            &[user],
            input.role,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn members(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(scope): ApiPath<Scope>,
) -> ApiResult<Json<Vec<Member>>> {
    Ok(Json(state.access.members(caller.into(), scope).await?))
}

async fn my_access(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
) -> ApiResult<Json<Vec<TeamAccess>>> {
    Ok(Json(state.access.my_access(caller.into()).await?))
}

async fn check(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(scope): ApiPath<Scope>,
    ValidatedJson(input): ValidatedJson<Check>,
) -> ApiResult<StatusCode> {
    state
        .access
        .check(caller.into(), scope, input.permission)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
