use std::collections::HashSet;
use std::str::FromStr;
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use redis::AsyncCommands;
use sqlx::{PgPool, Row};
use tracing::warn;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::PermissionResolver;
use crate::domain::permission::Permission;
use crate::domain::user::UserRole;

/// Reads role grants from Postgres and keeps them in Redis.
///
/// This resolver is consulted on every authorized request, so the round trip it
/// avoids is the one that would otherwise sit on the hot path. Postgres remains
/// the authority: Redis only ever holds a copy with a bounded lifetime, and the
/// copy is dropped the moment a grant changes, so a permission edit is visible
/// on the next request rather than at the end of the cache window.
pub struct CachedPermissionResolver {
    pool: PgPool,
    redis: redis::Client,
    ttl: StdDuration,
}

impl CachedPermissionResolver {
    pub fn new(pool: PgPool, redis: redis::Client, ttl_seconds: u64) -> Self {
        Self {
            pool,
            redis,
            ttl: StdDuration::from_secs(ttl_seconds),
        }
    }

    fn cache_key(role: UserRole) -> String {
        format!("perms:role:{}", role.as_str())
    }

    async fn read_cache(&self, role: UserRole) -> Option<HashSet<Permission>> {
        let mut conn = self.redis.get_multiplexed_async_connection().await.ok()?;
        let cached: Option<String> = conn.get(Self::cache_key(role)).await.ok()?;
        let cached = cached?;

        serde_json::from_str::<Vec<String>>(&cached)
            .ok()
            .map(|names| {
                names
                    .iter()
                    .filter_map(|name| Permission::from_str(name).ok())
                    .collect()
            })
    }

    async fn write_cache(&self, role: UserRole, permissions: &HashSet<Permission>) {
        let names: Vec<&str> = permissions.iter().map(|p| p.as_str()).collect();
        let Ok(payload) = serde_json::to_string(&names) else {
            return;
        };

        // A cache write that fails costs a database round trip on the next
        // request and nothing else, so it is logged rather than propagated.
        match self.redis.get_multiplexed_async_connection().await {
            Ok(mut conn) => {
                let result: redis::RedisResult<()> = conn
                    .set_ex(Self::cache_key(role), payload, self.ttl.as_secs())
                    .await;
                if let Err(error) = result {
                    warn!(%error, "failed to cache role permissions");
                }
            }
            Err(error) => warn!(%error, "failed to reach Redis to cache role permissions"),
        }
    }

    async fn invalidate(&self, role: UserRole) -> ServiceResult<()> {
        let mut conn = self
            .redis
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))?;

        // Unlike a cache write, a failed invalidation matters: it would let a
        // revoked permission keep working until the entry expired, so it is an
        // error the caller sees.
        let _: () = conn
            .del(Self::cache_key(role))
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))?;

        Ok(())
    }

    async fn load_from_database(&self, role: UserRole) -> ServiceResult<HashSet<Permission>> {
        let rows = sqlx::query("SELECT permission FROM role_permissions WHERE role = $1")
            .bind(role.as_str())
            .fetch_all(&self.pool)
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))?;

        let mut permissions = HashSet::new();
        for row in &rows {
            let name: String = row
                .try_get("permission")
                .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))?;

            match Permission::from_str(&name) {
                Ok(permission) => {
                    permissions.insert(permission);
                }
                // A grant naming something this build does not implement is
                // ignored rather than fatal, so a rollback to an older binary
                // does not take the service down.
                Err(error) => warn!(%error, role = role.as_str(), "ignoring unknown grant"),
            }
        }

        Ok(permissions)
    }
}

#[async_trait]
impl PermissionResolver for CachedPermissionResolver {
    async fn permissions_for(&self, role: UserRole) -> ServiceResult<HashSet<Permission>> {
        if let Some(cached) = self.read_cache(role).await {
            return Ok(cached);
        }

        let permissions = self.load_from_database(role).await?;
        self.write_cache(role, &permissions).await;

        Ok(permissions)
    }

    async fn grants(&self) -> ServiceResult<Vec<(UserRole, Permission)>> {
        let mut grants = Vec::new();
        for role in UserRole::ALL {
            let mut permissions: Vec<Permission> =
                self.permissions_for(role).await?.into_iter().collect();
            permissions.sort();
            grants.extend(permissions.into_iter().map(|permission| (role, permission)));
        }

        Ok(grants)
    }

    async fn replace_role_permissions(
        &self,
        role: UserRole,
        permissions: &[Permission],
    ) -> ServiceResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))?;

        sqlx::query("DELETE FROM role_permissions WHERE role = $1")
            .bind(role.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))?;

        for permission in permissions {
            sqlx::query(
                "INSERT INTO role_permissions (role, permission) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(role.as_str())
            .bind(permission.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))?;
        }

        tx.commit()
            .await
            .map_err(|e| ServiceError::Internal(anyhow::Error::new(e)))?;

        self.invalidate(role).await
    }
}
