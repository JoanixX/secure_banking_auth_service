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
pub mod showcase;
pub mod utils;

use std::sync::Arc;

use anyhow::Result;
use tracing::info;

use crate::api::state::AppState;
use crate::config::Config;
use crate::core::services::access_service::AccessService;
use crate::core::services::admin_service::AdminService;
use crate::core::services::auth_service::AuthService;
use crate::infra::cache::revocation::RedisRevocationStore;
use crate::infra::repo::access_repo::PgAccessRepository;
use crate::infra::repo::permission_repo::CachedPermissionResolver;
use crate::infra::repo::refresh_token_repo::PgRefreshTokenRepository;
use crate::infra::repo::user_repo::PgUserRepository;
use crate::infra::security::token::TokenService;
use crate::infra::security::{login::LoginGuard, totp::TotpStore};

/// Wire the adapters into the services and hand back the shared state.
///
/// This is the composition root: the only place that knows both which port
/// exists and which adapter satisfies it. Tests build the same state with their
/// own adapters.
pub fn build_state(config: Config, pool: sqlx::PgPool, redis: redis::Client) -> AppState {
    let passkeys = infra::passkeys::Passkeys::new(pool.clone(), redis.clone(), &config.oidc_issuer)
        .map(Arc::new);
    let browser = Arc::new(infra::repo::browser::BrowserStore::new(
        pool.clone(),
        &config.mfa_key,
    ));
    let oidc = Arc::new(infra::oidc::Provider::new(
        pool.clone(),
        redis.clone(),
        &config.mfa_key,
    ));
    let incidents = Arc::new(infra::repo::incident_repo::PgIncidents(pool.clone()));
    let access = Arc::new(AccessService::new(Arc::new(PgAccessRepository::new(
        pool.clone(),
    ))));
    let users = Arc::new(PgUserRepository::new(pool.clone()));
    let refresh_tokens = Arc::new(PgRefreshTokenRepository::new(pool.clone()));
    let revocations = Arc::new(RedisRevocationStore::new(redis.clone(), pool.clone()));
    let protection = Arc::new(LoginGuard::new(
        redis.clone(),
        &config.jwt_secret,
        TotpStore::new(pool.clone(), &config.mfa_key),
    ));
    let permissions = Arc::new(CachedPermissionResolver::new(
        pool,
        redis,
        config.permission_cache_seconds,
        &config.mfa_key,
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
        protection,
    ));

    let admin = Arc::new(AdminService::new(
        users,
        refresh_tokens,
        permissions.clone(),
        auth.clone(),
    ));

    AppState {
        passkeys,
        browser,
        oidc,
        incidents,
        access,
        auth,
        admin,
        tokens,
        revocations,
        permissions,
        config: Arc::new(config),
    }
}

/// Provision a super administrator at a new bootstrap address.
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

    match state.auth.bootstrap_admin(email, password).await {
        Ok(user) => {
            info!(user_id = %user.id, "bootstrap administrator created");
        }
        Err(core::error::ServiceError::EmailAlreadyRegistered) => {
            info!("bootstrap address already registered, preserving its current role");
        }
        Err(error) => return Err(error.into()),
    }

    Ok(())
}
