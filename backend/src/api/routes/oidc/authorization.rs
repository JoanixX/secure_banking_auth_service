use super::{current, Failure};
use crate::{
    api::state::AppState,
    domain::oidc::{Authorization, Grant},
};
use axum::{
    extract::{ConnectInfo, Query, State},
    http::{header, HeaderMap},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use chrono::Utc;
use serde::Deserialize;
use std::net::{Ipv4Addr, SocketAddr};
use url::Url;

fn cookie_name(issuer: &str) -> &'static str {
    if issuer.starts_with("https://") {
        "__Host-consent"
    } else {
        "consent"
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub(super) async fn begin(
    State(state): State<AppState>,
    request: Result<Query<Authorization>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, Failure> {
    let Query(input) = request.map_err(|_| Failure("invalid_request"))?;
    let client = state
        .oidc
        .client(input.client_id)
        .await?
        .ok_or(Failure("invalid_request"))?;
    if input.redirect_uri != client.redirect_uri || !input.valid() {
        return Err(Failure("invalid_request"));
    }
    if !client.allows(&input.scope) {
        return Err(Failure("invalid_scope"));
    }
    let (cookie, csrf) = state
        .oidc
        .begin(&input)
        .await?
        .ok_or(Failure("slow_down"))?;
    let issuer = &state.config.oidc_issuer;
    let secure = if issuer.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let binding = format!(
        "{}={cookie}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300{secure}",
        cookie_name(issuer)
    );
    let offline = format!(
        "<li>Keep access after you leave for up to {} hours, with a 24-hour idle limit</li>",
        state.config.refresh_token_expiration_days.min(7) * 24
    );
    let permissions = input
        .scope
        .split(' ')
        .map(|name| match name {
            "offline_access" => offline.as_str(),
            "openid" => "<li>Identify your account</li>",
            "email" => "<li>Read your email address</li>",
            "payments:read" => "<li>Read payments</li>",
            "payments:approve" => "<li>Approve payments</li>",
            _ => unreachable!(),
        })
        .collect::<String>();
    let team = client
        .team_id
        .map(|id| format!("<small>Team {id}</small>"))
        .unwrap_or_default();
    let html = include_str!("consent.html")
        .replace("{{csrf}}", &csrf)
        .replace("{{permissions}}", &permissions)
        .replace("{{team}}", &team)
        .replace("{{callback}}", &escape(&client.redirect_uri))
        .replace("{{application}}", &escape(&client.name));
    let callback = Url::parse(&client.redirect_uri).map_err(|_| Failure("invalid_request"))?;
    let csp = format!("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' {}",callback.origin().ascii_serialization());
    Ok((
        [
            (header::SET_COOKIE, binding),
            (header::CONTENT_SECURITY_POLICY, csp),
        ],
        Html(html),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Consent {
    csrf: String,
    decision: String,
    email: Option<String>,
    password: Option<String>,
    totp: Option<String>,
}

pub(super) async fn decide(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Result<Form<Consent>, axum::extract::rejection::FormRejection>,
) -> Result<Redirect, Failure> {
    let issuer = &state.config.oidc_issuer;
    if headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) != Some(issuer) {
        return Err(Failure("invalid_request"));
    }
    let Form(form) = body.map_err(|_| Failure("invalid_request"))?;
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| {
            v.split(';')
                .filter_map(|s| s.trim().split_once('='))
                .find(|(key, _)| *key == cookie_name(issuer))
        })
        .map(|(_, v)| v)
        .ok_or(Failure("invalid_request"))?;
    let input = state
        .oidc
        .take(cookie, &form.csrf)
        .await?
        .ok_or(Failure("invalid_request"))?;
    let client = state
        .oidc
        .client(input.client_id)
        .await?
        .ok_or(Failure("invalid_request"))?;
    if input.redirect_uri != client.redirect_uri {
        return Err(Failure("invalid_request"));
    }
    let mut callback = Url::parse(&client.redirect_uri).map_err(|_| Failure("invalid_request"))?;
    callback
        .query_pairs_mut()
        .append_pair("state", &input.state)
        .append_pair("iss", issuer);
    match form.decision.as_str() {
        "deny" => {
            callback
                .query_pairs_mut()
                .append_pair("error", "access_denied");
        }
        "allow" => {
            let email = form
                .email
                .filter(|s| s.len() <= 254)
                .ok_or(Failure("invalid_request"))?;
            let password = form
                .password
                .filter(|s| s.len() <= 256)
                .ok_or(Failure("invalid_request"))?;
            let ip = peer
                .map(|p| p.0.ip())
                .unwrap_or(Ipv4Addr::UNSPECIFIED.into());
            let user = state
                .auth
                .authenticate(&email, &password, form.totp.as_deref(), ip)
                .await?;
            let grant = Grant {
                sub: user.id,
                role: user.role,
                security_epoch: user.security_epoch,
                ver: state.revocations.token_version(user.id).await?,
                auth_time: Utc::now().timestamp(),
                scope: input.scope,
                nonce: input.nonce,
            };
            current(&state, &client, &grant, "access_denied").await?;
            let code = state
                .oidc
                .authorize(&client, &input.code_challenge, &grant)
                .await?;
            callback.query_pairs_mut().append_pair("code", &code);
            tracing::info!(client=%client.id,subject=%user.id,"OAuth access approved");
        }
        _ => return Err(Failure("invalid_request")),
    }
    Ok(Redirect::to(callback.as_str()))
}
