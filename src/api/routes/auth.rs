use axum::{
    extract::{State, Json},
    response::IntoResponse,
    http::StatusCode,
    routing::{post, get},
    Router,
};
use sqlx::PgPool;
use redis::Client;
use crate::config::Config;
use crate::api::dtos::auth::{RegisterRequest, LoginRequest};
use crate::infra::security::hashing;
use std::sync::Arc;

// estado compartido que le pasamos a los handlers.
#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub redis: Client,
    pub config: Config,
}

// definición de rutas de auth.
pub fn auth_routes() -> Router<AppState> {
    Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/refresh", post(refresh))
}

// handler de registro.
// NO implementamos la lógica completa (scaffolding), pero mostramos los pasos.
async fn register(
    State(_state): State<AppState>,
    Json(payload): Json<RegisterRequest>,
) -> impl IntoResponse {
    // 1. validar payload (automático con validator si lo configuramos en el extractor)
    // 2. hashear password con argon2
    let _hash = hashing::hash_password(&payload.password);
    
    // 3. guardar en postgres
    // 4. devolver 201 Created
    
    (StatusCode::CREATED, "usuario registrado (simulado)")
}

async fn login(
    State(_state): State<AppState>,
    Json(_payload): Json<LoginRequest>,
) -> impl IntoResponse {
    // 1. buscar usuario por email
    // 2. verificar password (argon2)
    // 3. generar par de tokens (access + refresh)
    // 4. devolver tokens
    (StatusCode::OK, "login exitoso (simulado)")
}

async fn refresh(
    State(_state): State<AppState>,
) -> impl IntoResponse {
    // lógica de rotación de refresh tokens
    (StatusCode::OK, "token refrescado (simulado)")
}
