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
        service_client,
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
        .route(
            "/admin/applications/:app/service-clients",
            post(register_service).get(list_services),
        )
        .route(
            "/admin/applications/:app/service-clients/:client/rotate",
            post(rotate_service),
        )
        .route(
            "/admin/applications/:app/service-clients/:client/disable",
            post(disable_service),
        )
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

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct ServiceRegistration {
    #[validate(length(min = 1, max = 100))]
    name: String,
    scopes: Vec<String>,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
struct RotateSecret {
    #[validate(range(min = 1))]
    credential_version: i64,
}

async fn register_service(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(app): ApiPath<Uuid>,
    ValidatedJson(input): ValidatedJson<ServiceRegistration>,
) -> ApiResult<impl IntoResponse> {
    require_owner(&caller)?;
    let name = input.name.trim();
    if name.is_empty()
        || name.chars().any(char::is_control)
        || !service_client::valid_policy(&input.scopes)
    {
        return Err(ServiceError::Validation("Invalid service name or scopes".into()).into());
    }
    let secret = random_token();
    let id = state
        .oidc
        .register_service(caller.user_id, app, name, &input.scopes, &secret)
        .await
        .map_err(ServiceError::Internal)?
        .ok_or_else(|| {
            ServiceError::Validation("Unknown application or duplicate service name".into())
        })?;
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "client_id":id,"client_secret":secret,"credential_version":1,
            "audience":service_client::audience(app),"grant_types":["client_credentials"],
            "token_endpoint_auth_method":"client_secret_basic","scopes":input.scopes
        })),
    ))
}

async fn list_services(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath(app): ApiPath<Uuid>,
) -> ApiResult<impl IntoResponse> {
    require_owner(&caller)?;
    let services = state
        .oidc
        .services(app)
        .await
        .map_err(ServiceError::Internal)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(services)))
}

async fn rotate_service(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath((app, id)): ApiPath<(Uuid, Uuid)>,
    ValidatedJson(input): ValidatedJson<RotateSecret>,
) -> ApiResult<impl IntoResponse> {
    require_owner(&caller)?;
    let secret = random_token();
    let version = state
        .oidc
        .rotate_service(caller.user_id, app, id, input.credential_version, &secret)
        .await
        .map_err(ServiceError::Internal)?
        .ok_or_else(|| {
            ServiceError::Validation("Unknown, disabled or stale service client".into())
        })?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "client_id":id,"client_secret":secret,"credential_version":version
        })),
    ))
}

async fn disable_service(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
    ApiPath((app, id)): ApiPath<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    require_owner(&caller)?;
    if !state
        .oidc
        .disable_service(caller.user_id, app, id)
        .await
        .map_err(ServiceError::Internal)?
    {
        return Err(ServiceError::Validation("Unknown or disabled service client".into()).into());
    }
    Ok(StatusCode::NO_CONTENT)
}
