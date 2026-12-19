use anyhow::{Context, Result};
use config::{Config as ConfigLoader, Environment, File};
use serde::Deserialize;

/// Runtime configuration.
///
/// Everything is read once at startup and nothing is re-read later, so a
/// misconfigured process fails while it is starting rather than in the middle
/// of a request. Values come from `config/default.toml` if present and are then
/// overridden by `AUTH_`-prefixed environment variables.
#[derive(Clone, Deserialize)]
pub struct Config {
    pub port: u16,
    pub database_url: String,
    pub database_max_connections: u32,
    pub redis_url: String,

    /// HMAC signing key. Symmetric, so every holder can mint as well as verify.
    pub jwt_secret: String,
    #[serde(deserialize_with = "read_mfa_key")]
    pub mfa_key: [u8; 32],
    /// Written into `iss` and required on verification.
    pub jwt_issuer: String,
    pub oidc_issuer: String,
    /// Written into `aud` and required on verification.
    pub jwt_audience: String,
    pub jwt_expiration_minutes: i64,
    pub refresh_token_expiration_days: i64,

    /// How long a role's permission set may be served from Redis. Edits drop
    /// the entry immediately, so this only bounds staleness after a write the
    /// service did not perform itself.
    pub permission_cache_seconds: u64,

    /// Comma-separated origin list, or `*` for any origin.
    pub cors_allowed_origins: String,

    /// Optional first administrator, created on startup if absent.
    pub bootstrap_admin_email: Option<String>,
    pub bootstrap_admin_password: Option<String>,
}

fn read_mfa_key<'de, D: serde::Deserializer<'de>>(input: D) -> Result<[u8; 32], D::Error> {
    let encoded = String::deserialize(input)?;
    let mut key = [0; 32];
    hex::decode_to_slice(encoded, &mut key)
        .map_err(|_| serde::de::Error::custom("AUTH_MFA_KEY must be 64 hex characters"))?;
    Ok(key)
}

impl Config {
    pub fn load() -> Result<Self> {
        let loader = ConfigLoader::builder()
            .set_default("port", 3000)?
            .set_default("database_max_connections", 10)?
            // A short access-token lifetime is what makes a leaked token a
            // bounded problem, and what makes carrying the role in the claims
            // acceptable.
            .set_default("jwt_expiration_minutes", 15)?
            .set_default("refresh_token_expiration_days", 7)?
            .set_default("jwt_issuer", "secure-auth-service")?
            .set_default("oidc_issuer", "http://localhost:3000")?
            .set_default("jwt_audience", "banking-api")?
            .set_default("permission_cache_seconds", 300)?
            .set_default("cors_allowed_origins", "http://localhost:8080")?
            .add_source(File::with_name("config/default").required(false))
            .add_source(Environment::with_prefix("AUTH"))
            .build()?;

        let mut config: Config = loader
            .try_deserialize()
            .context("configuration is incomplete; see .env.example for the required variables")?;

        config.bootstrap_admin_email = config.bootstrap_admin_email.filter(|s| !s.is_empty());
        config.bootstrap_admin_password = config.bootstrap_admin_password.filter(|s| !s.is_empty());
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.oidc_issuer.ends_with('/')
                && crate::domain::oidc::secure_url(&format!("{}/", self.oidc_issuer))
                && self
                    .oidc_issuer
                    .split_once("://")
                    .is_some_and(|(_, host)| !host.contains('/')),
            "AUTH_OIDC_ISSUER must be an HTTPS origin (HTTP allowed on loopback)"
        );
        // A default or throwaway signing key is the difference between a
        // service that authenticates and one that only appears to, so a short
        // secret stops the process here rather than being discovered later.
        anyhow::ensure!(
            self.jwt_secret.len() >= 32,
            "AUTH_JWT_SECRET must be at least 32 characters"
        );
        anyhow::ensure!(
            self.jwt_expiration_minutes > 0,
            "AUTH_JWT_EXPIRATION_MINUTES must be positive"
        );
        anyhow::ensure!(
            self.refresh_token_expiration_days > 0,
            "AUTH_REFRESH_TOKEN_EXPIRATION_DAYS must be positive"
        );

        anyhow::ensure!(
            self.mfa_key != [0; 32]
                && !hex::encode(self.mfa_key).eq_ignore_ascii_case(&self.jwt_secret)
                && self.mfa_key.as_slice() != self.jwt_secret.as_bytes(),
            "AUTH_MFA_KEY must be random and independent of AUTH_JWT_SECRET"
        );

        if self.bootstrap_admin_email.is_some() != self.bootstrap_admin_password.is_some() {
            anyhow::bail!(
                "AUTH_BOOTSTRAP_ADMIN_EMAIL and AUTH_BOOTSTRAP_ADMIN_PASSWORD must be set together"
            );
        }

        Ok(())
    }
}
