//! OAuth endpoints are outside the first-party HS256 middleware. The token
//! endpoint authenticates the client and each resource accepts its own access token profile.
pub mod admin;
mod authorization;
mod services;
mod token;

use crate::{
    api::state::AppState,
    core::error::ServiceError,
    domain::{
        access::{Action, Actor, Scope},
        oidc::{Grant, SCOPES},
    },
    infra::oidc::Client,
};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/oauth/jwks", get(keys))
        .route(
            "/oauth/authorize",
            get(authorization::begin).post(authorization::decide),
        )
        .route(
            "/oauth/applications/:app/reports/:kind",
            get(services::report),
        )
        .route("/oauth/token", post(token::exchange))
        .route("/oauth/revoke", post(token::revoke))
        .route(
            "/oauth/userinfo",
            get(token::userinfo).post(token::userinfo),
        )
        .route(
            "/oauth/applications/:app/teams/:team/check",
            post(token::check),
        )
        .layer(DefaultBodyLimit::max(8192))
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                let headers = response.headers_mut();
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
                headers.insert(
                    header::REFERRER_POLICY,
                    HeaderValue::from_static("same-origin"),
                );
                headers.insert(
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                );
                response
            },
        ))
}

async fn discovery(State(state): State<AppState>) -> Json<Value> {
    let issuer = &state.config.oidc_issuer;
    let scopes = [
        SCOPES.as_slice(),
        crate::domain::service_client::SCOPES.as_slice(),
    ]
    .concat();
    Json(json!({
        "issuer":issuer,
        "authorization_response_iss_parameter_supported":true,
        "authorization_endpoint":format!("{issuer}/oauth/authorize"),
        "revocation_endpoint":format!("{issuer}/oauth/revoke"),
        "revocation_endpoint_auth_methods_supported":["none","client_secret_basic"],
        "token_endpoint":format!("{issuer}/oauth/token"),
        "userinfo_endpoint":format!("{issuer}/oauth/userinfo"),
        "jwks_uri":format!("{issuer}/oauth/jwks"),
        "scopes_supported":scopes,
        "response_types_supported":["code"],
        "response_modes_supported":["query"],
        "grant_types_supported":["authorization_code","refresh_token","client_credentials"],
        "code_challenge_methods_supported":["S256"],
        "token_endpoint_auth_methods_supported":["none","client_secret_basic"],
        "subject_types_supported":["public"],
        "id_token_signing_alg_values_supported":["RS256"],
        "claims_supported":["sub","iss","aud","iat","exp","auth_time","amr","nonce","sid","at_hash","email"]
    }))
}

async fn keys(State(state): State<AppState>) -> Result<Json<Value>, Failure> {
    Ok(Json(state.oidc.keys.jwks().await?))
}

struct Failure(&'static str);

impl From<anyhow::Error> for Failure {
    fn from(_: anyhow::Error) -> Self {
        tracing::error!("OAuth dependency failed");
        Self("temporarily_unavailable")
    }
}

impl From<ServiceError> for Failure {
    fn from(e: ServiceError) -> Self {
        match e {
            ServiceError::LoginThrottled(_) => Self("slow_down"),
            ServiceError::Internal(_) | ServiceError::LoginUnavailable => {
                Self("temporarily_unavailable")
            }
            _ => Self("access_denied"),
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let status = match self.0 {
            "invalid_client" | "invalid_token" => StatusCode::UNAUTHORIZED,
            "insufficient_scope" | "access_denied" => StatusCode::FORBIDDEN,
            "temporarily_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
            "slow_down" => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::BAD_REQUEST,
        };
        let mut response = (status, Json(json!({"error":self.0}))).into_response();
        let challenge = match self.0 {
            "invalid_client" => "Basic realm=\"token\"",
            "invalid_token" => "Bearer error=\"invalid_token\"",
            "insufficient_scope" => "Bearer error=\"insufficient_scope\"",
            _ => return response,
        };
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(challenge),
        );
        response
    }
}

// Check the entire requested grant at approval, exchange and resource use.
// Removal of even one permission invalidates the grant.
async fn current(
    state: &AppState,
    client: &Client,
    grant: &Grant,
    denied: &'static str,
) -> Result<String, Failure> {
    if !client.allows(&grant.scope) {
        return Err(Failure(denied));
    }
    let email = state.oidc.email(grant).await?.ok_or(Failure(denied))?;
    match state.revocations.check_version(grant.sub, grant.ver).await {
        Err(ServiceError::TokenRevoked) => return Err(Failure(denied)),
        other => other?,
    }
    for name in grant.scope.split(' ') {
        let action = match name {
            "payments:read" => Action::Read,
            "payments:approve" => Action::Approve,
            _ => continue,
        };
        let actor = Actor {
            id: grant.sub,
            role: grant.role,
        };
        let scope = Scope {
            application_id: client.application_id,
            team_id: client.team_id.ok_or(Failure(denied))?,
        };
        match state.access.check(actor, scope, action).await {
            Err(ServiceError::AccessDenied) => return Err(Failure(denied)),
            other => other?,
        }
    }
    Ok(email)
}
