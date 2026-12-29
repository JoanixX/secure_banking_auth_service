//! Same-origin frontend with an explicit allowlist of first-party operations.
mod passkeys;
mod passwordless;

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::{admin, auth};
use crate::{
    api::{
        dtos::auth::LoginRequest,
        error::{ApiError, ApiResult},
        extract::{ApiPath, AuthenticatedUser, ValidatedJson},
        middleware::auth::authenticate,
        state::AppState,
    },
    core::error::ServiceError,
    domain::{permission::Permission, session::RevocationReason},
    guard,
    infra::repo::browser::MAX_AGE,
};

const COOKIE: &str = "__Host-bank-session";

#[derive(Clone)]
struct Browser {
    id: Uuid,
    csrf: String,
}

pub fn routes(state: &AppState) -> Router<AppState> {
    let private = Router::new()
        .merge(passkeys::routes(state))
        .route(
            "/session",
            get(session).route_layer(guard!(state, Permission::ProfileRead)),
        )
        .route("/sessions/:id/revoke", post(revoke))
        .route("/logout", post(logout))
        .route("/logout-all", post(logout_all))
        .route(
            "/admin/users",
            get(admin::list_users).route_layer(guard!(state, Permission::UsersRead)),
        )
        .route(
            "/admin/users/:id/revoke-sessions",
            post(passkeys::revoke_sessions).route_layer(guard!(state, Permission::SessionsRevoke)),
        )
        .route(
            "/admin/users/:id/revoke-sessions/start",
            post(passkeys::start_revocation).route_layer(guard!(state, Permission::SessionsRevoke)),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), identify));
    let api = private
        .merge(passwordless::routes())
        .route("/login", post(login))
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::from_fn_with_state(state.clone(), origin));
    Router::new()
        .nest("/bff", api)
        .route(
            "/account",
            get(|| async { Html(include_str!("account.html")) }),
        )
        .route("/account/app.js", get(script))
        .route("/account/style.css", get(styles))
        .layer(middleware::map_response(security_headers))
}

async fn script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("app.js"),
    )
}

async fn styles() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("style.css"),
    )
}

async fn security_headers(mut response: Response) -> Response {
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CONTENT_SECURITY_POLICY,HeaderValue::from_static(
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"));
    response
}

fn error(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({"error":code}))).into_response()
}

fn only<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(first)
}

async fn origin(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    // A custom header prevents simple form submissions, including login
    // CSRF. No browser route opts into cross-origin credential sharing.
    if only(headers, "x-bff") != Some("1")
        || headers.contains_key(header::AUTHORIZATION)
        || ((req.method() != Method::GET || headers.contains_key(header::ORIGIN))
            && only(headers, "origin") != Some(state.config.oidc_issuer.as_str()))
    {
        return error(StatusCode::FORBIDDEN, "invalid_origin");
    }
    next.run(req).await
}

fn handle(headers: &HeaderMap) -> Option<&str> {
    cookie_value(headers, COOKIE)
}

fn cookie_value<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    let mut matches = only(headers, "cookie")?
        .split(';')
        .filter_map(|p| p.trim().split_once('='))
        .filter(|(name, _)| *name == cookie_name);
    let (_, value) = matches.next()?;
    (matches.next().is_none()
        && value.len() == 43
        && value
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"-_".contains(&v)))
    .then_some(value)
}

async fn identify(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(raw) = handle(req.headers()) else {
        return error(StatusCode::UNAUTHORIZED, "signed_out");
    };
    let csrf = state.browser.csrf(raw);
    if req.method() != Method::GET
        && !only(req.headers(), "x-csrf-token")
            .is_some_and(|v| bool::from(v.as_bytes().ct_eq(csrf.as_bytes())))
    {
        return error(StatusCode::FORBIDDEN, "invalid_csrf");
    }
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        state
            .browser
            .resume(&state.tokens, state.revocations.as_ref(), raw),
    )
    .await;
    let active = match result {
        Ok(Ok(Some(active))) => active,
        Ok(Ok(None)) => return error(StatusCode::UNAUTHORIZED, "signed_out"),
        _ => return error(StatusCode::SERVICE_UNAVAILABLE, "session_unavailable"),
    };
    let Ok(mut value) = HeaderValue::from_str(&format!("Bearer {}", active.access)) else {
        return error(StatusCode::UNAUTHORIZED, "signed_out");
    };
    value.set_sensitive(true);
    req.headers_mut().insert(header::AUTHORIZATION, value);
    req.headers_mut().remove(header::COOKIE);
    req.extensions_mut().insert(Browser {
        id: active.id,
        csrf,
    });
    authenticate(State(state), req, next).await
}

fn device(headers: &HeaderMap) -> String {
    let ua = only(headers, "user-agent").unwrap_or_default();
    let browser = [
        ("Edg/", "Edge"),
        ("Firefox/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]
    .into_iter()
    .find(|(key, _)| ua.contains(key))
    .map_or("Browser", |(_, name)| name);
    let platform = [
        ("Android", "Android"),
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("Windows", "Windows"),
        ("Macintosh", "macOS"),
        ("Linux", "Linux"),
    ]
    .into_iter()
    .find(|(key, _)| ua.contains(key));
    platform.map_or_else(
        || browser.to_owned(),
        |(_, os)| format!("{browser} on {os}"),
    )
}

fn cookie(value: &str, age: i64) -> Response {
    let cookie =
        format!("{COOKIE}={value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={age}");
    (StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response()
}

async fn login(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    ValidatedJson(input): ValidatedJson<LoginRequest>,
) -> ApiResult<Response> {
    let ip = peer
        .map(|p| p.0.ip())
        .unwrap_or(Ipv4Addr::UNSPECIFIED.into());
    let user = state
        .auth
        .authenticate(&input.email, &input.password, input.totp.as_deref(), ip)
        .await?;
    state
        .revocations
        .check_version(user.id, user.token_version)
        .await?;
    let raw = state
        .browser
        .start(&state.tokens, &user, &device(&headers))
        .await
        .map_err(ServiceError::Internal)?;
    Ok(cookie(&raw, MAX_AGE))
}

async fn session(
    State(state): State<AppState>,
    Extension(browser): Extension<Browser>,
    caller: AuthenticatedUser,
) -> ApiResult<Json<Value>> {
    let Json(profile) = auth::me(State(state.clone()), caller.clone()).await?;
    let devices = state
        .browser
        .devices(caller.user_id)
        .await
        .map_err(ServiceError::Internal)?;
    Ok(Json(
        json!({"profile":profile,"current":browser.id,"devices":devices,"csrf":browser.csrf}),
    ))
}

async fn revoke(
    State(state): State<AppState>,
    Extension(browser): Extension<Browser>,
    caller: AuthenticatedUser,
    ApiPath(id): ApiPath<Uuid>,
) -> ApiResult<StatusCode> {
    if id == browser.id {
        return Err(ApiError::BadRequest(
            "Use logout for the current device".into(),
        ));
    }
    if !state
        .browser
        .end(caller.user_id, id)
        .await
        .map_err(ServiceError::Internal)?
    {
        return Ok(StatusCode::NOT_FOUND);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn logout(
    State(state): State<AppState>,
    Extension(browser): Extension<Browser>,
    caller: AuthenticatedUser,
) -> ApiResult<Response> {
    state
        .browser
        .end(caller.user_id, browser.id)
        .await
        .map_err(ServiceError::Internal)?;
    Ok(cookie("", 0))
}

async fn logout_all(
    State(state): State<AppState>,
    caller: AuthenticatedUser,
) -> ApiResult<Response> {
    state
        .auth
        .logout_all(caller.user_id, RevocationReason::LogoutAll)
        .await?;
    Ok(cookie("", 0))
}
