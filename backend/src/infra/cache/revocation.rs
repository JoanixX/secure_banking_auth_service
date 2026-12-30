use async_trait::async_trait;
use chrono::{DateTime, Utc};
use redis::AsyncCommands;
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::RevocationStore;

mod outbox;

/// Redis mirrors individual denials and account revisions. Only a positive
/// cache hit can decide an individual denial without consulting PostgreSQL.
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

    fn jti_key(jti: Uuid) -> String {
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
    async fn cache_denial(&self, jti: Uuid, expires_at: DateTime<Utc>) -> ServiceResult<()> {
        if expires_at <= Utc::now() {
            return Ok(());
        }

        // Use the signed absolute expiry even if publication was delayed.
        let mut conn = self.connection().await?;
        redis::cmd("SET")
            .arg(Self::jti_key(jti))
            .arg(1_u8)
            .arg("EXAT")
            .arg(expires_at.timestamp())
            .query_async::<()>(&mut conn)
            .await
            .map_err(|e| ServiceError::Internal(e.into()))
    }

    async fn has_cached_denial(&self, jti: Uuid) -> ServiceResult<bool> {
        let mut conn = self.connection().await?;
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
