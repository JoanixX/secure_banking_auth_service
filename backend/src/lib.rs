//! A token-based identity service: registration, sign-in, role-based
//! authorization, refresh-token rotation with reuse detection, and revocation.
//!
//! The crate is split so that the security decisions can be tested without
//! infrastructure. `domain` holds entities, `core` holds the rules and the
//! traits they depend on, `infra` holds the Postgres and Redis adapters that
//! satisfy those traits, and `api` translates HTTP into core calls and back.
//! Dependencies point inward: nothing in `core` names a database.

pub mod api;
pub mod config;
pub mod core;
pub mod domain;
pub mod infra;
pub mod utils;

use std::sync::Arc;

use anyhow::Result;
use tracing::info;

use crate::api::state::AppState;
use crate::config::Config;
use crate::core::services::admin_service::AdminService;
use crate::core::services::auth_service::AuthService;
use crate::infra::cache::revocation::RedisRevocationStore;
use crate::infra::repo::permission_repo::CachedPermissionResolver;
use crate::infra::repo::refresh_token_repo::PgRefreshTokenRepository;
use crate::infra::repo::user_repo::PgUserRepository;
use crate::infra::security::token::TokenService;

/// Wire the adapters into the services and hand back the shared state.
///
/// This is the composition root: the only place that knows both which port
/// exists and which adapter satisfies it. Tests build the same state with their
/// own adapters.
pub fn build_state(config: Config, pool: sqlx::PgPool, redis: redis::Client) -> AppState {
    let users = Arc::new(PgUserRepository::new(pool.clone()));
    let refresh_tokens = Arc::new(PgRefreshTokenRepository::new(pool.clone()));
    let revocations = Arc::new(RedisRevocationStore::new(redis.clone()));
    let permissions = Arc::new(CachedPermissionResolver::new(
        pool,
        redis,
        config.permission_cache_seconds,
    ));

    let tokens = Arc::new(TokenService::new(
        &config.jwt_secret,
        config.jwt_issuer.clone(),
        config.jwt_audience.clone(),
        config.jwt_expiration_minutes,
    ));

    let auth = Arc::new(AuthService::new(
        users.clone(),
        refresh_tokens.clone(),
        revocations.clone(),
        tokens.clone(),
        config.refresh_token_expiration_days,
    ));

    let admin = Arc::new(AdminService::new(
        users,
        refresh_tokens,
        permissions.clone(),
        auth.clone(),
    ));

    AppState {
        auth,
        admin,
        tokens,
        revocations,
        permissions,
        config: Arc::new(config),
    }
}

/// Create the account an operator uses to make the first real administrator.
///
/// Without this, a fresh database has no one who can grant anything, and the
/// only way to promote the first user would be a manual UPDATE. The credentials
/// come from the environment and the account is created once: on later starts
/// the address already exists and nothing happens, so restarting the service
/// cannot silently reset an administrator's password.
pub async fn bootstrap_admin(state: &AppState, config: &Config) -> Result<()> {
    let (Some(email), Some(password)) = (
        config.bootstrap_admin_email.as_deref(),
        config.bootstrap_admin_password.as_deref(),
    ) else {
        return Ok(());
    };

    match state.auth.register(email, password).await {
        Ok(user) => {
            // `register` always produces the least-privileged role, so the
            // promotion is a separate step.
            let promoted = state
                .admin
                .set_role(uuid::Uuid::nil(), user.id, domain::user::UserRole::Admin)
                .await?;
            info!(user_id = %promoted.id, "bootstrap administrator created");
        }
        Err(core::error::ServiceError::EmailAlreadyRegistered) => {
            info!("bootstrap administrator already exists; leaving it untouched");
        }
        Err(error) => return Err(error.into()),
    }

    Ok(())
}
