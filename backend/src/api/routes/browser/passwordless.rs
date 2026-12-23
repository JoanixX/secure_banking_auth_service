//! Public WebAuthn endpoints use the same Origin and custom-header checks
//! as password login. A separate HttpOnly cookie binds the two requests.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::{
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use super::{cookie, cookie_value, device};
use crate::{
    api::{error::ApiResult, state::AppState},
    core::error::ServiceError,
    domain::oidc::random_token,
    infra::{passkeys::LIFETIME, repo::browser::MAX_AGE},
};

const BINDING: &str = "__Host-bank-passkey";

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/passkeys/login/start", post(start))
        .route("/passkeys/login/finish", post(finish))
}

fn address(peer: Option<ConnectInfo<SocketAddr>>) -> IpAddr {
    peer.map(|p| p.0.ip())
        .unwrap_or(Ipv4Addr::UNSPECIFIED.into())
}

fn binding_cookie(value: &str, age: u64) -> HeaderValue {
    let mut header = HeaderValue::from_str(&format!(
        "{BINDING}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={age}"
    ))
    .expect("base64url cookie");
    header.set_sensitive(true);
    header
}

async fn start(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
) -> ApiResult<Response> {
    let store = state
        .passkeys
        .as_ref()
        .ok_or(ServiceError::LoginUnavailable)?;
    let binding = random_token();
    let options = store
        .begin_login(&binding, address(peer), &state.config.jwt_secret)
        .await?;
    Ok((
        [(header::SET_COOKIE, binding_cookie(&binding, LIFETIME))],
        Json(options),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    transaction: Uuid,
    credential: Value,
    totp: Option<String>,
}

async fn finish(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(input): Json<Finish>,
) -> ApiResult<Response> {
    let store = state
        .passkeys
        .as_ref()
        .ok_or(ServiceError::LoginUnavailable)?;
    let binding = cookie_value(&headers, BINDING).ok_or(ServiceError::InvalidCredentials)?;
    let assertion = store
        .verify_login(binding, input.transaction, input.credential)
        .await?;
    let user = state
        .auth
        .authorize_passkey(&assertion, input.totp.as_deref(), address(peer))
        .await?;
    let version = state.revocations.token_version(user.id).await?;
    let raw = state
        .browser
        .start_login(
            &state.tokens,
            &user,
            version,
            &device(&headers),
            Some(assertion),
        )
        .await?;
    let mut response = cookie(&raw, MAX_AGE);
    response
        .headers_mut()
        .append(header::SET_COOKIE, binding_cookie("", 0));
    Ok(response)
}
