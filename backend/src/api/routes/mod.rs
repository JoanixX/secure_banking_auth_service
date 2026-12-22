pub mod access;
pub mod admin;
pub mod auth;
pub mod browser;
pub mod incidents;
pub mod oidc;

use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use serde_json::json;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::api::middleware::auth::authenticate;
use crate::api::state::AppState;
use crate::domain::permission::Permission;
use crate::guard;

/// Assemble the application.
///
/// First-party routes use the shared session guard. Delegated endpoints
/// have separate credential rules and stay outside URI tracing.
pub fn build_router(state: AppState) -> Router {
    let public = Router::new()
        .route("/auth/register", post(auth::register))
        .route("/auth/login", post(auth::login))
        .route("/auth/recover", post(incidents::recover))
        .route("/auth/refresh", post(auth::refresh));

    let api = public
        .merge(authenticated_routes(&state))
        .with_state(state.clone());

    Router::new()
        .route("/health", get(health))
        .nest("/api/v1", api)
        .layer(cors_layer(&state))
        .layer(TraceLayer::new_for_http())
        .merge(browser::routes(&state).with_state(state.clone()))
        .merge(oidc::routes().with_state(state))
}

fn authenticated_routes(state: &AppState) -> Router<AppState> {
    let session = Router::new()
        .route("/auth/logout", post(auth::logout))
        .route("/auth/logout-all", post(auth::logout_all))
        .route("/auth/change-password", post(auth::change_password))
        .route(
            "/me",
            get(auth::me).route_layer(guard!(state, Permission::ProfileRead)),
        );

    let administration = Router::new()
        .route(
            "/admin/invitations",
            post(auth::invite).route_layer(guard!(state, Permission::UsersWrite)),
        )
        .route(
            "/admin/invitations/:id/revoke",
            post(auth::revoke_invitation).route_layer(guard!(state, Permission::UsersWrite)),
        )
        .route(
            "/admin/users",
            get(admin::list_users).route_layer(guard!(state, Permission::UsersRead)),
        )
        .route(
            "/admin/users/:id",
            get(admin::get_user).route_layer(guard!(state, Permission::UsersRead)),
        )
        .route(
            "/admin/users/:id/role",
            patch(admin::update_role).route_layer(guard!(state, Permission::UsersWrite)),
        )
        .route(
            "/admin/users/:id/status",
            patch(admin::update_status).route_layer(guard!(state, Permission::UsersWrite)),
        )
        .route(
            "/admin/users/:id/sessions",
            get(admin::list_sessions).route_layer(guard!(state, Permission::SessionsRead)),
        )
        .route(
            "/admin/users/:id/revoke-sessions",
            post(admin::revoke_sessions).route_layer(guard!(state, Permission::SessionsRevoke)),
        )
        .route(
            "/admin/roles",
            get(admin::list_role_grants).route_layer(guard!(state, Permission::RolesRead)),
        )
        .route(
            "/admin/roles/:role/permissions",
            put(admin::replace_role_permissions).route_layer(guard!(state, Permission::RolesWrite)),
        );

    // Applied last, so it wraps every route in this group and runs before the
    // per-route permission checks inside it.
    session
        .merge(administration)
        .merge(access::routes())
        .merge(incidents::routes())
        .merge(oidc::admin::routes())
        .route_layer(axum::middleware::from_fn_with_state::<
            _,
            _,
            (axum::extract::State<AppState>, axum::extract::Request),
        >(state.clone(), authenticate))
}

/// Liveness probe. Deliberately says nothing about dependencies: it answers
/// whether the process is up, which is all an orchestrator should restart on.
async fn health() -> (StatusCode, Json<serde_json::Value>) {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

fn cors_layer(state: &AppState) -> CorsLayer {
    let layer = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::PUT,
            Method::OPTIONS,
        ])
        .expose_headers([header::RETRY_AFTER])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);

    let configured = state.config.cors_allowed_origins.trim();

    if configured == "*" {
        // Credentials are carried in an Authorization header rather than a
        // cookie, so a wildcard origin does not expose the API to a browser
        // that has not already been given a token. It is still the loosest
        // setting and is meant for local development.
        return layer.allow_origin(AllowOrigin::any());
    }

    let origins: Vec<HeaderValue> = configured
        .split(',')
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect();

    layer.allow_origin(origins)
}
