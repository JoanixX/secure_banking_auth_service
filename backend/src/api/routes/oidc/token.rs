use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    Form, Json,
};
use chrono::Utc;
use data_encoding::BASE64;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{current, Failure};
use crate::{
    api::state::AppState,
    domain::oidc::{audience, digest, verifier_valid, Access, LIFETIME},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Exchange {
    grant_type: String,
    client_id: Option<Uuid>,
    redirect_uri: String,
    code: String,
    code_verifier: String,
}

fn credential<'a>(headers: &'a HeaderMap, scheme: &str) -> Option<&'a str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (kind, value) = values.next()?.to_str().ok()?.split_once(' ')?;
    (kind.eq_ignore_ascii_case(scheme) && values.next().is_none()).then_some(value)
}

fn identify(headers: &HeaderMap, id: Option<Uuid>) -> Option<(Uuid, Option<String>)> {
    if !headers.contains_key(header::AUTHORIZATION) {
        return Some((id?, None));
    }
    let bytes = BASE64
        .decode(credential(headers, "Basic")?.as_bytes())
        .ok()?;
    let (raw, secret) = std::str::from_utf8(&bytes).ok()?.split_once(':')?;
    let client = Uuid::parse_str(raw).ok()?;
    if id.is_some_and(|value| value != client) {
        return None;
    }
    Some((client, Some(secret.to_owned())))
}

pub(super) async fn exchange(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Form<Exchange>, axum::extract::rejection::FormRejection>,
) -> Result<Json<Value>, Failure> {
    let Form(input) = body.map_err(|_| Failure("invalid_request"))?;
    if input.grant_type != "authorization_code" {
        return Err(Failure("unsupported_grant_type"));
    }
    let (id, secret) = identify(&headers, input.client_id).ok_or(Failure("invalid_client"))?;
    let client = state
        .oidc
        .client(id)
        .await?
        .filter(|c| c.accepts(secret.as_deref()))
        .ok_or(Failure("invalid_client"))?;
    if client.redirect_uri != input.redirect_uri
        || !verifier_valid(&input.code_verifier)
        || input.code.len() != 43
    {
        return Err(Failure("invalid_grant"));
    }
    let sid = client.session(&input.code, &digest(&input.code_verifier));
    let grant = state
        .oidc
        .redeem(&sid)
        .await?
        .ok_or(Failure("invalid_grant"))?;
    current(&state, &client, &grant, "invalid_grant").await?;
    let iat = Utc::now().timestamp();
    let claims = Access {
        aud: audience(client.application_id),
        iss: state.config.oidc_issuer.clone(),
        client_id: id,
        team_id: client.team_id,
        jti: Uuid::new_v4(),
        sid,
        iat,
        exp: iat + LIFETIME,
        grant,
    };
    let subject = claims.grant.sub;
    let tokens = state.oidc.keys.issue(claims).await?;
    tracing::info!(client=%id,%subject,"OAuth code exchanged");
    Ok(Json(tokens))
}

// Bound the complete online decision, including cache and pool waits.
async fn resource(
    state: &AppState,
    headers: &HeaderMap,
    scope: &str,
) -> Result<(Access, String), Failure> {
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        verify_access(state, headers, scope),
    )
    .await
    .map_err(|_| Failure("temporarily_unavailable"))?
}

async fn verify_access(
    state: &AppState,
    headers: &HeaderMap,
    scope: &str,
) -> Result<(Access, String), Failure> {
    let raw = credential(headers, "Bearer").ok_or(Failure("invalid_token"))?;
    let claims = state
        .oidc
        .keys
        .verify(raw, &state.config.oidc_issuer)
        .await?
        .ok_or(Failure("invalid_token"))?;
    let client = state
        .oidc
        .client(claims.client_id)
        .await?
        .ok_or(Failure("invalid_token"))?;
    if claims.aud != audience(client.application_id)
        || claims.team_id != client.team_id
        || !state.oidc.live(&claims.sid).await?
    {
        return Err(Failure("invalid_token"));
    }
    if !claims.grant.scope.split(' ').any(|s| s == scope) {
        return Err(Failure("insufficient_scope"));
    }
    let email = current(state, &client, &claims.grant, "invalid_token").await?;
    Ok((claims, email))
}

pub(super) async fn userinfo(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, Failure> {
    let (claims, email) = resource(&state, &headers, "openid").await?;
    let mut info = json!({"sub":claims.grant.sub});
    if claims.grant.scope.split(' ').any(|s| s == "email") {
        info["email"] = json!(email);
    }
    Ok(Json(info))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Check {
    permission: String,
}

pub(super) async fn check(
    State(state): State<AppState>,
    Path((app, team)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<Check>,
) -> Result<StatusCode, Failure> {
    if !matches!(
        input.permission.as_str(),
        "payments:read" | "payments:approve"
    ) {
        return Err(Failure("invalid_request"));
    }
    let (claims, _) = resource(&state, &headers, &input.permission).await?;
    if claims.aud != audience(app) || claims.team_id != Some(team) {
        return Err(Failure("insufficient_scope"));
    }
    Ok(StatusCode::NO_CONTENT)
}
