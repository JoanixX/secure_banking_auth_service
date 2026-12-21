use axum::{
    extract::{ConnectInfo, Path, State},
    http::{header, HeaderMap, StatusCode},
    Form, Json,
};
use chrono::Utc;
use data_encoding::BASE64;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{current, services, Failure};
use crate::{
    api::state::AppState,
    domain::oidc::{audience, digest, verifier_valid, Access, Grant, LIFETIME},
    infra::oidc::Client,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Exchange {
    grant_type: String,
    client_id: Option<Uuid>,
    redirect_uri: Option<String>,
    code: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Revocation {
    client_id: Option<Uuid>,
    token: String,
    token_type_hint: Option<String>,
}

pub(super) fn credential<'a>(headers: &'a HeaderMap, scheme: &str) -> Option<&'a str> {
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

async fn authenticate_client(
    state: &AppState,
    headers: &HeaderMap,
    client_id: Option<Uuid>,
) -> Result<Client, Failure> {
    let (id, secret) = identify(headers, client_id).ok_or(Failure("invalid_client"))?;
    state
        .oidc
        .client(id)
        .await?
        .filter(|c| c.accepts(secret.as_deref()))
        .ok_or(Failure("invalid_client"))
}

pub(super) async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Form<Revocation>, axum::extract::rejection::FormRejection>,
) -> Result<StatusCode, Failure> {
    let Form(input) = body.map_err(|_| Failure("invalid_request"))?;
    if input.token.is_empty() {
        return Err(Failure("invalid_request"));
    }
    if let Some((id, Some(secret))) = identify(&headers, input.client_id) {
        if let Some(service) = state.oidc.service(id).await? {
            services::revoke(
                &state,
                id,
                &secret,
                &service,
                &input.token,
                input.token_type_hint.as_deref(),
            )
            .await?;
            return Ok(StatusCode::OK);
        }
    }
    let client = authenticate_client(&state, &headers, input.client_id).await?;
    if input.token_type_hint.as_deref() == Some("access_token") {
        return Err(Failure("unsupported_token_type"));
    }
    state
        .oidc
        .revoke_refresh(&state.config.oidc_issuer, client.id, &input.token)
        .await?;
    // Unknown, foreign and already revoked credentials get the same response.
    Ok(StatusCode::OK)
}

pub(super) async fn exchange(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<std::net::SocketAddr>>,
    headers: HeaderMap,
    body: Result<Form<Exchange>, axum::extract::rejection::FormRejection>,
) -> Result<Json<Value>, Failure> {
    let Form(input) = body.map_err(|_| Failure("invalid_request"))?;
    if input.grant_type == "client_credentials" {
        if input.redirect_uri.is_some()
            || input.code.is_some()
            || input.code_verifier.is_some()
            || input.refresh_token.is_some()
        {
            return Err(Failure("invalid_request"));
        }
        let Some((id, Some(secret))) = identify(&headers, input.client_id) else {
            return Err(Failure("invalid_client"));
        };
        return services::issue(
            &state,
            peer,
            id,
            &secret,
            input.scope.as_deref().unwrap_or_default(),
        )
        .await;
    }
    if !matches!(
        input.grant_type.as_str(),
        "authorization_code" | "refresh_token"
    ) {
        return Err(Failure("unsupported_grant_type"));
    }
    let client = authenticate_client(&state, &headers, input.client_id).await?;
    if input.grant_type == "refresh_token" {
        if input.code.is_some() || input.redirect_uri.is_some() || input.code_verifier.is_some() {
            return Err(Failure("invalid_request"));
        }
        let raw = input.refresh_token.ok_or(Failure("invalid_request"))?;
        return refresh(&state, &client, &raw, input.scope.as_deref()).await;
    }
    if input.refresh_token.is_some() || input.scope.is_some() {
        return Err(Failure("invalid_request"));
    }
    let (Some(redirect), Some(verifier), Some(code)) =
        (input.redirect_uri, input.code_verifier, input.code)
    else {
        return Err(Failure("invalid_request"));
    };
    if client.redirect_uri != redirect || !verifier_valid(&verifier) || code.len() != 43 {
        return Err(Failure("invalid_grant"));
    }
    let sid = client.session(&code, &digest(&verifier));
    let grant = state
        .oidc
        .redeem(&sid)
        .await?
        .ok_or(Failure("invalid_grant"))?;
    current(&state, &client, &grant, "invalid_grant").await?;
    let refresh_token = if grant.renewable() {
        Some(
            state
                .oidc
                .start_family(
                    &state.config.oidc_issuer,
                    &client,
                    &sid,
                    &grant,
                    state.config.refresh_token_expiration_days,
                )
                .await?
                .ok_or(Failure("invalid_grant"))?,
        )
    } else {
        None
    };
    issue(&state, &client, sid, grant, refresh_token, None).await
}

async fn refresh(
    state: &AppState,
    client: &Client,
    raw: &str,
    scope: Option<&str>,
) -> Result<Json<Value>, Failure> {
    let family = state
        .oidc
        .family(&state.config.oidc_issuer, client.id, raw)
        .await?
        .ok_or(Failure("invalid_grant"))?;
    let grant = &family.grant_data.0;
    if !grant.renewable() || !state.oidc.live(&family.sid).await? {
        return Err(Failure("invalid_grant"));
    }
    if scope.is_some_and(|requested| requested != grant.scope) {
        return Err(Failure("invalid_scope"));
    }
    current(state, client, grant, "invalid_grant").await?;
    let successor = state
        .oidc
        .rotate_refresh(&family, raw)
        .await?
        .ok_or(Failure("invalid_grant"))?;
    issue(
        state,
        client,
        family.sid,
        family.grant_data.0,
        Some(successor),
        Some(family.expires_at.timestamp()),
    )
    .await
}

async fn issue(
    state: &AppState,
    client: &Client,
    sid: String,
    grant: Grant,
    refresh_token: Option<String>,
    deadline: Option<i64>,
) -> Result<Json<Value>, Failure> {
    let iat = Utc::now().timestamp();
    let exp = (iat + LIFETIME).min(deadline.unwrap_or(i64::MAX));
    if exp <= iat {
        return Err(Failure("invalid_grant"));
    }
    let claims = Access {
        aud: audience(client.application_id),
        iss: state.config.oidc_issuer.clone(),
        client_id: client.id,
        team_id: client.team_id,
        jti: Uuid::new_v4(),
        sid,
        iat,
        exp,
        grant,
    };
    let subject = claims.grant.sub;
    let mut tokens = state.oidc.keys.issue(claims).await?;
    if let Some(raw) = refresh_token {
        tokens["refresh_token"] = json!(raw);
    }
    tracing::info!(client=%client.id,%subject,renewed=deadline.is_some(),"OAuth tokens issued");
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
        || (claims.grant.renewable()
            && !state
                .oidc
                .family_active(&claims.iss, client.id, &claims.sid)
                .await?)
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
