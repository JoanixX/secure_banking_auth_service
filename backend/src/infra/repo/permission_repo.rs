//! PostgreSQL selects a policy version for every authorization decision.
//! A delayed fill can only populate its own version, even after a removal.
mod cache;

use std::collections::HashSet;

use async_trait::async_trait;
use sqlx::PgPool;
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::PermissionResolver;
use crate::domain::{
    access::Actor,
    permission::{Permission, RolePolicy},
    user::UserRole,
};
use cache::PolicyCache;

pub struct CachedPermissionResolver {
    pool: PgPool,
    cache: PolicyCache,
}

fn db(error: sqlx::Error) -> ServiceError {
    ServiceError::Internal(error.into())
}

fn known_permissions(names: Vec<String>) -> HashSet<Permission> {
    names
        .into_iter()
        .filter_map(|name| name.parse().ok())
        .collect()
}

const SNAPSHOT: &str = "SELECT version, ARRAY(
    SELECT permission FROM role_permissions g WHERE g.role=v.role ORDER BY permission COLLATE \"C\"
) FROM role_policy_versions v WHERE role=$1";

impl CachedPermissionResolver {
    pub fn new(pool: PgPool, redis: redis::Client, ttl_seconds: u64, root: &[u8; 32]) -> Self {
        Self {
            pool,
            cache: PolicyCache::new(redis, ttl_seconds, root),
        }
    }
}

#[async_trait]
impl PermissionResolver for CachedPermissionResolver {
    async fn permissions_for(&self, role: UserRole) -> ServiceResult<HashSet<Permission>> {
        let version: Uuid =
            sqlx::query_scalar("SELECT version FROM role_policy_versions WHERE role=$1")
                .bind(role.as_str())
                .fetch_one(&self.pool)
                .await
                .map_err(db)?;
        if let Some(grants) = self.cache.get(role, version).await {
            return Ok(grants);
        }

        // An edit may have committed during the Redis read. Pair the grants
        // with the version returned by the same statement, even for empty roles.
        let (version, names): (Uuid, Vec<String>) = sqlx::query_as(SNAPSHOT)
            .bind(role.as_str())
            .fetch_one(&self.pool)
            .await
            .map_err(db)?;
        let grants = known_permissions(names);
        self.cache.put(role, version, &grants).await;
        Ok(grants)
    }

    async fn grants(&self) -> ServiceResult<Vec<RolePolicy>> {
        // One statement pairs each version with its grants, including empty
        // policies. A separate version query could bless an outdated form.
        let rows: Vec<(String, Uuid, Vec<String>)> = sqlx::query_as(
            "SELECT v.role, v.version, ARRAY(
                SELECT permission FROM role_permissions g WHERE g.role=v.role
             ) FROM role_policy_versions v WHERE v.role=ANY($1)",
        )
        .bind(UserRole::ALL.map(|role| role.as_str()).as_slice())
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        UserRole::ALL
            .into_iter()
            .map(|role| {
                let (_, version, names) = rows
                    .iter()
                    .find(|(name, _, _)| name == role.as_str())
                    .ok_or_else(|| {
                        ServiceError::Internal(anyhow::anyhow!("missing policy version for {role}"))
                    })?;
                // Never present a partial policy for full replacement.
                let mut permissions = names
                    .iter()
                    .map(|name| name.parse::<Permission>())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(anyhow::Error::from)?;
                permissions.sort();
                Ok(RolePolicy {
                    role,
                    version: *version,
                    permissions,
                })
            })
            .collect()
    }

    async fn replace_role_permissions(
        &self,
        actor: Actor,
        role: UserRole,
        expected_version: Uuid,
        permissions: &[Permission],
    ) -> ServiceResult<()> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        sqlx::query(
            "SELECT id FROM users WHERE id=$1 AND role=$2
                     AND is_active AND NOT incident_blocked FOR SHARE",
        )
        .bind(actor.id)
        .bind(actor.role.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or(ServiceError::AccessDenied)?;

        // Lock the editor and target in a stable order. A role with no grants
        // still has a row to lock, so two replacements cannot merge by accident.
        let locked = sqlx::query(
            "SELECT role FROM role_policy_versions
                     WHERE role IN ($1,$2) ORDER BY role FOR UPDATE",
        )
        .bind(actor.role.as_str())
        .bind(role.as_str())
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        if locked.len() != 1 + usize::from(role != actor.role) {
            return Err(ServiceError::AccessDenied);
        }
        sqlx::query(
            "SELECT 1 FROM role_permissions WHERE role=$1
                     AND permission='roles:write' FOR SHARE",
        )
        .bind(actor.role.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or(ServiceError::PermissionDenied(Permission::RolesWrite))?;

        let (previous_version, previous): (Uuid, Vec<String>) = sqlx::query_as(SNAPSHOT)
            .bind(role.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        // Check under the target lock after reauthorizing the editor. Even a
        // stale request that happens to match the current set must be reviewed.
        if previous_version != expected_version {
            return Err(ServiceError::PolicyConflict);
        }
        let mut names: Vec<_> = permissions.iter().map(Permission::as_str).collect();
        names.sort_unstable();
        names.dedup();
        if previous == names {
            return tx.commit().await.map_err(db);
        }
        sqlx::query("DELETE FROM role_permissions WHERE role=$1 AND permission <> ALL($2)")
            .bind(role.as_str())
            .bind(&names)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        sqlx::query(
            "INSERT INTO role_permissions(role,permission)
                     SELECT $1,unnest($2::text[]) ON CONFLICT DO NOTHING",
        )
        .bind(role.as_str())
        .bind(&names)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        sqlx::query(
            "INSERT INTO role_policy_audit
            (actor_id,role,previous_version,version,previous_permissions,permissions)
            SELECT $1,role,$3,version,$4,$5 FROM role_policy_versions WHERE role=$2",
        )
        .bind(actor.id)
        .bind(role.as_str())
        .bind(previous_version)
        .bind(previous)
        .bind(&names)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        // No Redis operation follows commit. Future readers select the new key.
        tx.commit().await.map_err(db)
    }
}
