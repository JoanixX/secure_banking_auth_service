use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use redis::AsyncCommands;
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::RevocationStore;

/// Redis-backed revocation state.
///
/// Two kinds of entry live here, and both are chosen so that revocation costs
/// one key lookup on the request path rather than a query:
///
/// * `revoked:jti:<jti>` denies one specific access token.
/// * `ver:user:<id>` is a counter; every access token a user holds that carries
///   a lower version is denied.
///
/// Both carry a TTL equal to the longest time the information can still matter,
/// so the store's size is bounded by traffic in that window and nothing has to
/// sweep it. Redis expiry is doing the garbage collection that a revocation
/// table in Postgres would need a cron job for.
pub struct RedisRevocationStore {
    client: redis::Client,
}

impl RedisRevocationStore {
    pub fn new(client: redis::Client) -> Self {
        Self { client }
    }

    async fn connection(&self) -> ServiceResult<redis::aio::MultiplexedConnection> {
        self.client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))
    }

    fn jti_key(jti: &str) -> String {
        format!("revoked:jti:{jti}")
    }

    fn version_key(user_id: Uuid) -> String {
        format!("ver:user:{user_id}")
    }
}

#[async_trait]
impl RevocationStore for RedisRevocationStore {
    async fn revoke_jti(&self, jti: &str, expires_at: DateTime<Utc>) -> ServiceResult<()> {
        let ttl = (expires_at - Utc::now()).num_seconds();
        if ttl <= 0 {
            // The token has already expired, so verification rejects it without
            // help. Writing the key would only add a row that means nothing.
            return Ok(());
        }

        let mut conn = self.connection().await?;
        let _: () = conn
            .set_ex(Self::jti_key(jti), 1_u8, ttl as u64)
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))?;

        Ok(())
    }

    async fn is_jti_revoked(&self, jti: &str) -> ServiceResult<bool> {
        let mut conn = self.connection().await?;
        // A Redis failure surfaces as an error rather than a `false`. Treating
        // an unreachable deny list as "nothing is revoked" would turn an outage
        // into an authorization bypass.
        conn.exists(Self::jti_key(jti))
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))
    }

    async fn token_version(&self, user_id: Uuid) -> ServiceResult<u64> {
        let mut conn = self.connection().await?;
        let stored: Option<u64> = conn
            .get(Self::version_key(user_id))
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))?;

        // A missing key means nothing has been revoked for this user, which is
        // version zero — the same value stamped into their tokens.
        Ok(stored.unwrap_or(0))
    }

    async fn bump_token_version(&self, user_id: Uuid, retain_for: Duration) -> ServiceResult<u64> {
        let key = Self::version_key(user_id);
        let ttl = retain_for.num_seconds().max(1);
        let mut conn = self.connection().await?;

        // INCR and EXPIRE travel together so the counter cannot be left without
        // a lifetime, which would leak one key per revoked user forever.
        let (version,): (u64,) = redis::pipe()
            .atomic()
            .incr(&key, 1_u64)
            .expire(&key, ttl)
            .ignore()
            .query_async(&mut conn)
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))?;

        Ok(version)
    }
}
