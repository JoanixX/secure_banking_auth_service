//! First-party credential management. Registration state belongs exclusively
//! to the server. No registration result can create a login session.
pub(crate) mod login;
mod repository;
mod step_up;

use std::time::Duration;

use chrono::{DateTime, Utc};
use data_encoding::BASE64URL_NOPAD;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::domain::{oidc::digest, user::UserRole};

pub(crate) const LIFETIME: u64 = 120;
pub const LIMIT: usize = 8;

pub struct Passkeys {
    pool: PgPool,
    cache: redis::Client,
    origin: String,
    rp_id: String,
    verifier: Webauthn,
}

#[derive(Clone, Copy)]
pub struct Owner {
    pub user: Uuid,
    pub session: Uuid,
    pub epoch: i64,
    pub version: i64,
    pub role: UserRole,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct Summary {
    id: Uuid,
    label: String,
    created_at: DateTime<Utc>,
}

#[derive(Serialize, Deserialize)]
struct Pending {
    registration: PasskeyRegistration,
    label: String,
    expires: DateTime<Utc>,
}

#[derive(Debug)]
pub enum Failure {
    Proof(crate::core::error::ServiceError),
    InvalidLabel,
    Invalid,
    Conflict,
    NotFound,
    SignedOut,
    Unavailable,
}

impl From<sqlx::Error> for Failure {
    fn from(_: sqlx::Error) -> Self {
        tracing::error!("Passkey storage operation failed");
        Self::Unavailable
    }
}

impl Passkeys {
    // Numeric loopback addresses remain usable by existing API clients.
    // WebAuthn requires a domain, including localhost for development.
    pub fn new(pool: PgPool, cache: redis::Client, issuer: &str) -> Option<Self> {
        let origin = Url::parse(issuer).ok()?;
        let rp_id = origin.domain()?;
        let verifier = WebauthnBuilder::new(rp_id, &origin)
            .ok()?
            .rp_name("Banking ID")
            .timeout(Duration::from_secs(LIFETIME))
            .build()
            .ok()?;
        Some(Self {
            pool,
            cache,
            origin: issuer.to_owned(),
            rp_id: rp_id.to_owned(),
            verifier,
        })
    }

    fn key(&self, owner: Owner, transaction: Uuid) -> String {
        // A request from another session cannot even consume this attempt.
        format!(
            "passkey:register:v1:{}:{}:{}:{}:{}",
            digest(&self.origin),
            owner.user,
            owner.session,
            owner.epoch,
            transaction
        )
    }

    pub async fn start(&self, owner: Owner, email: &str, label: String) -> Result<Value, Failure> {
        let excluded = self.exclusions(owner.user).await?;
        if excluded.len() >= LIMIT {
            return Err(Failure::Conflict);
        }
        let (challenge, registration) = self
            .verifier
            .start_passkey_registration(owner.user, email, email, Some(excluded))
            .map_err(|_| Failure::Unavailable)?;
        let mut options = serde_json::to_value(challenge).map_err(|_| Failure::Unavailable)?;
        // Request discoverability for future usernameless sign-in. A client
        // preference is not evidence of hardware or storage properties.
        let selection = &mut options["publicKey"]["authenticatorSelection"];
        selection["residentKey"] = json!("required");
        selection["requireResidentKey"] = json!(true);
        let transaction = Uuid::new_v4();
        let pending = Pending {
            registration,
            label,
            expires: Utc::now() + chrono::Duration::seconds(LIFETIME as i64),
        };
        let state = serde_json::to_vec(&pending).map_err(|_| Failure::Unavailable)?;
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut conn = self.cache.get_multiplexed_async_connection().await?;
            conn.set_ex::<_, _, ()>(self.key(owner, transaction), state, LIFETIME)
                .await
        })
        .await
        .map_err(|_| Failure::Unavailable)?
        .map_err(|_| Failure::Unavailable)?;
        Ok(json!({"transaction":transaction, "publicKey":options["publicKey"]}))
    }

    pub async fn finish(
        &self,
        owner: Owner,
        transaction: Uuid,
        response: Value,
    ) -> Result<Summary, Failure> {
        let raw: Option<Vec<u8>> = tokio::time::timeout(Duration::from_secs(2), async {
            let mut conn = self.cache.get_multiplexed_async_connection().await?;
            redis::cmd("GETDEL")
                .arg(self.key(owner, transaction))
                .query_async(&mut conn)
                .await
        })
        .await
        .map_err(|_| Failure::Unavailable)?
        .map_err(|_| Failure::Unavailable)?;
        let pending: Pending =
            serde_json::from_slice(&raw.ok_or(Failure::Invalid)?).map_err(|_| Failure::Invalid)?;
        if pending.expires <= Utc::now() {
            return Err(Failure::Invalid);
        }
        let credential: RegisterPublicKeyCredential =
            serde_json::from_value(response).map_err(|_| Failure::Invalid)?;
        if credential.type_ != "public-key"
            || credential.id != BASE64URL_NOPAD.encode(&credential.raw_id)
            || !(1..=1023).contains(&credential.raw_id.len())
        {
            return Err(Failure::Invalid);
        }
        let passkey = self
            .verifier
            .finish_passkey_registration(&credential, &pending.registration)
            .map_err(|_| Failure::Invalid)?;
        if passkey.cred_id() != &credential.raw_id {
            return Err(Failure::Invalid);
        }
        self.insert(owner, transaction, pending, passkey).await
    }
}
