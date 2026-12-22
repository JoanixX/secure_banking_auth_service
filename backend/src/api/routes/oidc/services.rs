//! Machine credentials grant read-only access to application aggregates.
use std::{net::SocketAddr, time::Duration};

use axum::{
    extract::{ConnectInfo, Path, State},
    http::HeaderMap,
    Json,
};
use chrono::Utc;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{token::credential, Failure};
use crate::{
    api::state::AppState,
    domain::{
        oidc::{digest, LIFETIME},
        service_client::{
            allows, audience, GrantType, ServiceAccess, ACCESS_REPORT, INCIDENT_REPORT,
        },
    },
    infra::oidc::services::Service,
};

async fn authenticate(
    state: &AppState,
    id: Uuid,
    secret: &str,
    service: &Service,
    operation: &str,
) -> Result<(), Failure> {
    if !state
        .oidc
        .service_budget(&format!("{operation}:{id}"), 30)
        .await?
    {
        return Err(Failure("slow_down"));
    }
    if !service.accepts(secret) {
        return Err(Failure("invalid_client"));
    }
    Ok(())
}

pub(super) async fn issue(
    state: &AppState,
    peer: Option<ConnectInfo<SocketAddr>>,
    id: Uuid,
    secret: &str,
    scope: &str,
) -> Result<Json<Value>, Failure> {
    let source = peer
        .map(|socket| socket.0.ip().to_canonical().to_string())
        .unwrap_or_default();
    if !state
        .oidc
        .service_budget(&format!("peer:{}", digest(&source)), 120)
        .await?
    {
        return Err(Failure("slow_down"));
    }
    let service = state
        .oidc
        .service(id)
        .await?
        .ok_or(Failure("invalid_client"))?;
    authenticate(state, id, secret, &service, "issue").await?;
    if !allows(&service.scopes, scope) {
        return Err(Failure("invalid_scope"));
    }
    let iat = Utc::now().timestamp();
    let claims = ServiceAccess {
        iss: state.config.oidc_issuer.clone(),
        sub: ServiceAccess::subject(id),
        aud: audience(service.application_id),
        client_id: id,
        grant_type: GrantType::ClientCredentials,
        credential_version: service.credential_version,
        scope: scope.to_owned(),
        jti: Uuid::new_v4(),
        iat,
        exp: iat + LIFETIME,
    };
    let token = state.oidc.keys.sign_service(&claims).await?;
    if !state.oidc.activate_service_token(&claims).await? {
        return Err(Failure("invalid_client"));
    }
    Ok(Json(
        json!({"access_token":token,"token_type":"Bearer","expires_in":LIFETIME,"scope":scope}),
    ))
}

pub(super) async fn revoke(
    state: &AppState,
    id: Uuid,
    secret: &str,
    service: &Service,
    raw: &str,
    hint: Option<&str>,
) -> Result<(), Failure> {
    authenticate(state, id, secret, service, "revoke").await?;
    if hint == Some("refresh_token") {
        return Err(Failure("unsupported_token_type"));
    }
    // Foreign, expired and unknown tokens have the same success response.
    if let Some(claims) = state
        .oidc
        .keys
        .verify_service(
            raw,
            &state.config.oidc_issuer,
            &audience(service.application_id),
        )
        .await?
    {
        if claims.client_id == id && claims.sub == ServiceAccess::subject(id) {
            state.oidc.revoke_service_token(id, claims.jti).await?;
        }
    }
    Ok(())
}

async fn authorize(
    state: &AppState,
    app: Uuid,
    headers: &HeaderMap,
    scope: &str,
) -> Result<(), Failure> {
    let token = credential(headers, "Bearer").ok_or(Failure("invalid_token"))?;
    let claims = state
        .oidc
        .keys
        .verify_service(token, &state.config.oidc_issuer, &audience(app))
        .await?
        .ok_or(Failure("invalid_token"))?;
    if claims.sub != ServiceAccess::subject(claims.client_id)
        || !state.oidc.service_active(&claims, app).await?
    {
        return Err(Failure("invalid_token"));
    }
    if !claims.scope.split(' ').any(|s| s == scope) {
        return Err(Failure("insufficient_scope"));
    }
    Ok(())
}

pub(super) async fn report(
    State(state): State<AppState>,
    Path((app, kind)): Path<(Uuid, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, Failure> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let data = match kind.as_str() {
            "access" => {
                authorize(&state, app, &headers, ACCESS_REPORT).await?;
                state.oidc.access_report(app).await?
            }
            "incidents" => {
                authorize(&state, app, &headers, INCIDENT_REPORT).await?;
                state.oidc.incident_report(app).await?
            }
            _ => return Err(Failure("invalid_request")),
        };
        Ok(Json(data))
    })
    .await
    .map_err(|_| Failure("temporarily_unavailable"))?
}
