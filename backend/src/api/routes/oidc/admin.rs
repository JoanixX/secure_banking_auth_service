use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;
use validator::Validate;

use crate::{
    api::{
        error::ApiResult,
        extract::{ApiPath, AuthenticatedUser, ValidatedJson},
        state::AppState,
    },
    core::error::ServiceError,
    domain::{
        oidc::{audience, has, random_token, secure_url, valid_scopes},
        user::UserRole,
    },
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/applications/:app/clients", post(register))
        .route(
            "/admin/applications/:app/clients/:client/disable",
            post(disable),
        )
        .route("/admin/oidc/keys/rotate", post(rotate))
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct Registration {
    redirect_uri: String,
    scopes: Vec<String>,
    team_id: Option<Uuid>,
    confidential: bool,
}

fn require_owner(caller: &AuthenticatedUser) -> Result<(), ServiceError> {
    if caller.role != UserRole::SuperAdmin {
        return Err(ServiceError::AccessDenied);
    }
    Ok(())
}

async fn register(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(app): ApiPath<Uuid>,
    ValidatedJson(input): ValidatedJson<Registration>,
) -> ApiResult<impl IntoResponse> {
    require_owner(&caller)?;
    if !secure_url(&input.redirect_uri) || !valid_scopes(&input.scopes, input.team_id) {
        return Err(ServiceError::Validation("Invalid redirect URI or scope policy".into()).into());
    }
    let secret = input.confidential.then(random_token);
    let id = state
        .oidc
        .register(
            caller.user_id,
            app,
            input.team_id,
            &input.redirect_uri,
            &input.scopes,
            secret.as_deref(),
        )
        .await
        .map_err(ServiceError::Internal)?
        .ok_or_else(|| ServiceError::Validation("Unknown application or team".into()))?;
    tracing::info!(actor=%caller.user_id,client=%id,application=%app,"OAuth client registered");
    let mut response =
        json!({"client_id":id,"audience":audience(app),"grant_types":["authorization_code"]});
    if has(&input.scopes, "offline_access") {
        response["grant_types"] = json!(["authorization_code", "refresh_token"]);
    }
    if let Some(secret) = secret {
        response["client_secret"] = json!(secret);
    }
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(response),
    ))
}

async fn disable(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath((app, client)): ApiPath<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    require_owner(&caller)?;
    if !state
        .oidc
        .disable(app, client)
        .await
        .map_err(ServiceError::Internal)?
    {
        return Err(ServiceError::Validation("Unknown or inactive client".into()).into());
    }
    tracing::info!(actor=%caller.user_id,%client,application=%app,"OAuth client disabled");
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
) -> ApiResult<impl IntoResponse> {
    require_owner(&caller)?;
    let kid = state
        .oidc
        .keys
        .rotate()
        .await
        .map_err(ServiceError::Internal)?;
    tracing::info!(actor=%caller.user_id,%kid,"OIDC signing key rotated");
    Ok(Json(json!({"kid":kid})))
}
