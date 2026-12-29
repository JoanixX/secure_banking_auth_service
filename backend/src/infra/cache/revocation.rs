use async_trait::async_trait;
use chrono::{DateTime, Utc};
use redis::AsyncCommands;
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::RevocationStore;

mod outbox;

/// Redis owns the single-token deny list and mirrors account revisions.
/// Only PostgreSQL can allocate a new revision.
pub struct RedisRevocationStore {
    client: redis::Client,
    pool: sqlx::PgPool,
}

impl RedisRevocationStore {
    pub fn new(client: redis::Client, pool: sqlx::PgPool) -> Self {
        Self { client, pool }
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

    // Lua numbers exactly represent every revision allowed by the SQL check.
    // A stale worker can acknowledge a superseded event. A request using
    // that same revision must be rejected. Never extend the TTL on replay.
    async fn publish(&self, user: Uuid, version: i64) -> ServiceResult<bool> {
        let result = tokio::time::timeout(std::time::Duration::from_millis(500), async {
            let mut conn = self.connection().await?;
            redis::Script::new(
                "local v = tonumber(ARGV[1])
                 local old = tonumber(redis.call('GET', KEYS[1]) or '0')
                 if old > v then return 0 end
                 if old < v then redis.call('SET', KEYS[1], ARGV[1], 'EX', 86400) end
                 return 1",
            )
            .key(format!("rev:user:{user}"))
            .arg(version)
            .invoke_async::<bool>(&mut conn)
            .await
            .map_err(|e| ServiceError::Internal(e.into()))
        })
        .await;
        result.map_err(|_| ServiceError::LoginUnavailable)?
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

    async fn check_version(&self, user_id: Uuid, version: i64) -> ServiceResult<()> {
        if !self.publish(user_id, version).await? {
            return Err(ServiceError::TokenRevoked);
        }
        Ok(())
    }

    async fn sync_pending(&self, user_id: Uuid) -> ServiceResult<()> {
        self.deliver_one(Some(user_id))
            .await
            .map(|_| ())
            .map_err(ServiceError::Internal)
    }
}
