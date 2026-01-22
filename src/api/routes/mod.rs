use axum::Router;
use sqlx::PgPool;
use redis::Client;
use crate::config::Config;

mod auth;

use auth::{auth_routes, AppState};

// función principal para configurar todas las rutas de la api.
pub fn configure_routes(db: PgPool, redis: Client, config: Config) -> Router {
    let state = AppState { db, redis, config };

    Router::new()
        .nest("/api/v1/auth", auth_routes())
        .with_state(state)
}
