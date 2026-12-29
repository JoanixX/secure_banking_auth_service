use std::str::FromStr;

use async_trait::async_trait;
use chrono::Utc;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::refresh_token_repo::revoke_all_in;
use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::UserRepository;
use crate::domain::invitation::Invitation;
use crate::domain::permission::Permission;
use crate::domain::session::RevocationReason;
use crate::domain::user::{User, UserRole};

/// Postgres adapter for [`UserRepository`].
///
/// Queries are the runtime-checked `sqlx::query` family rather than the
/// compile-time macros, so the crate builds and its unit tests run without a
/// database reachable at compile time.
pub struct PgUserRepository {
    pool: PgPool,
}

impl PgUserRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

const COLUMNS: &str = "id, email, password_hash, role, (is_active AND NOT incident_blocked) AS is_active, security_epoch, token_version, created_at, updated_at";

fn map_user(row: &PgRow) -> ServiceResult<User> {
    let role: String = row.try_get("role").map_err(to_internal)?;

    Ok(User {
        id: row.try_get("id").map_err(to_internal)?,
        email: row.try_get("email").map_err(to_internal)?,
        password_hash: row.try_get("password_hash").map_err(to_internal)?,
        role: UserRole::from_str(&role)
            .map_err(|e| ServiceError::Internal(anyhow::anyhow!("stored role is unusable: {e}")))?,
        security_epoch: row.try_get("security_epoch").map_err(to_internal)?,
        token_version: row.try_get("token_version").map_err(to_internal)?,
        is_active: row.try_get("is_active").map_err(to_internal)?,
        created_at: row.try_get("created_at").map_err(to_internal)?,
        updated_at: row.try_get("updated_at").map_err(to_internal)?,
    })
}

fn to_internal(error: sqlx::Error) -> ServiceError {
    ServiceError::Internal(anyhow::Error::new(error))
}

// Check live authority inside the transaction, including at redemption.
// A cached grant or a previously issued JWT cannot override a demotion.
async fn require_issuer(tx: &mut sqlx::PgConnection, actor: Uuid) -> ServiceResult<()> {
    sqlx::query(
        "SELECT 1 FROM users u JOIN role_permissions p ON p.role = u.role
         WHERE u.id = $1 AND u.is_active AND NOT u.incident_blocked AND u.role IN ('admin', 'super_admin')
           AND p.permission = 'users:write' FOR SHARE OF u, p",
    )
    .bind(actor)
    .fetch_optional(tx)
    .await
    .map_err(to_internal)?
    .ok_or(ServiceError::PermissionDenied(Permission::UsersWrite))?;
    Ok(())
}

async fn insert_user(executor: impl sqlx::PgExecutor<'_>, user: &User) -> ServiceResult<User> {
    let row = sqlx::query(&format!(
        "INSERT INTO users (id, email, password_hash, role, is_active, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING {COLUMNS}"
    ))
    .bind(user.id)
    .bind(&user.email)
    .bind(&user.password_hash)
    .bind(user.role.as_str())
    .bind(user.is_active)
    .bind(user.created_at)
    .bind(user.updated_at)
    .fetch_one(executor)
    .await
    .map_err(|error| match &error {
        // The unique index is the authority on whether an address is taken.
        // Checking first and inserting second would leave a race between the
        // two statements; letting the constraint decide closes it.
        sqlx::Error::Database(db) if db.constraint() == Some("users_email_key") => {
            ServiceError::EmailAlreadyRegistered
        }
        _ => to_internal(error),
    })?;

    map_user(&row)
}

#[async_trait]
impl UserRepository for PgUserRepository {
    async fn create(&self, user: &User) -> ServiceResult<User> {
        insert_user(&self.pool, user).await
    }

    async fn issue_invitation(&self, invitation: &Invitation) -> ServiceResult<()> {
        let mut tx = self.pool.begin().await.map_err(to_internal)?;
        require_issuer(&mut tx, invitation.issued_by).await?;
        sqlx::query(
            "INSERT INTO invitations (id, email, token_hash, issued_by, expires_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (email) DO UPDATE
             SET id = EXCLUDED.id, token_hash = EXCLUDED.token_hash,
                 issued_by = EXCLUDED.issued_by, issued_at = clock_timestamp(),
                 expires_at = EXCLUDED.expires_at, revoked_at = NULL, revoked_by = NULL
             WHERE invitations.consumed_at IS NULL",
        )
        .bind(invitation.id)
        .bind(&invitation.email)
        .bind(&invitation.token_hash)
        .bind(invitation.issued_by)
        .bind(invitation.expires_at)
        .execute(&mut *tx)
        .await
        .map_err(to_internal)?;

        // Check after acquiring the invitation row so concurrent redemption
        // cannot leave a fresh invitation pointing to an existing account.
        let taken: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)")
            .bind(&invitation.email)
            .fetch_one(&mut *tx)
            .await
            .map_err(to_internal)?;
        if taken {
            return Err(ServiceError::EmailAlreadyRegistered);
        }
        tx.commit().await.map_err(to_internal)
    }

    async fn revoke_invitation(&self, id: Uuid, actor: Uuid) -> ServiceResult<()> {
        let mut tx = self.pool.begin().await.map_err(to_internal)?;
        require_issuer(&mut tx, actor).await?;
        let result = sqlx::query(
            "UPDATE invitations SET revoked_at = clock_timestamp(), revoked_by = $2
             WHERE id = $1 AND consumed_at IS NULL AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(actor)
        .execute(&mut *tx)
        .await
        .map_err(to_internal)?;
        if result.rows_affected() == 0 {
            return Err(ServiceError::InvalidInvitation);
        }
        tx.commit().await.map_err(to_internal)
    }

    async fn check_invitation(&self, email: &str, token_hash: &str) -> ServiceResult<()> {
        sqlx::query(
            "SELECT 1 FROM invitations WHERE email = $1 AND token_hash = $2
             AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > clock_timestamp()",
        )
        .bind(email)
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(to_internal)?
        .ok_or(ServiceError::InvalidInvitation)?;
        Ok(())
    }

    async fn create_invited(&self, user: &User, token_hash: &str) -> ServiceResult<User> {
        let mut tx = self.pool.begin().await.map_err(to_internal)?;
        let (issuer, invitation): (Uuid, Uuid) = sqlx::query_as(
            "UPDATE invitations SET consumed_at = clock_timestamp()
             WHERE email = $1 AND token_hash = $2 AND consumed_at IS NULL
               AND revoked_at IS NULL AND expires_at > clock_timestamp()
             RETURNING issued_by, id",
        )
        .bind(&user.email)
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(to_internal)?
        .ok_or(ServiceError::InvalidInvitation)?;
        require_issuer(&mut tx, issuer)
            .await
            .map_err(|err| match err {
                ServiceError::PermissionDenied(_) => ServiceError::InvalidInvitation,
                other => other,
            })?;
        let created = insert_user(&mut *tx, user).await?;
        sqlx::query(
            "INSERT INTO security_audit(subject_id,action,evidence_id)
             VALUES ($1,'invitation.redeemed',$2)",
        )
        .bind(created.id)
        .bind(invitation)
        .execute(&mut *tx)
        .await
        .map_err(to_internal)?;
        tx.commit().await.map_err(to_internal)?;
        Ok(created)
    }

    async fn find_by_email(&self, email: &str) -> ServiceResult<Option<User>> {
        let row = sqlx::query(&format!("SELECT {COLUMNS} FROM users WHERE email = $1"))
            .bind(email)
            .fetch_optional(&self.pool)
            .await
            .map_err(to_internal)?;

        row.as_ref().map(map_user).transpose()
    }

    async fn find_by_id(&self, id: Uuid) -> ServiceResult<Option<User>> {
        let row = sqlx::query(&format!("SELECT {COLUMNS} FROM users WHERE id = $1"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(to_internal)?;

        row.as_ref().map(map_user).transpose()
    }

    async fn find_for_session(&self, id: Uuid, jti: Uuid) -> ServiceResult<Option<User>> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM users WHERE id=$1
             AND NOT EXISTS (SELECT 1 FROM revoked_access_tokens WHERE jti=$2)"
        ))
        .bind(id)
        .bind(jti)
        .fetch_optional(&self.pool)
        .await
        .map_err(to_internal)?;
        row.as_ref().map(map_user).transpose()
    }

    async fn list(&self, limit: i64, offset: i64) -> ServiceResult<Vec<User>> {
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM users ORDER BY created_at DESC, id LIMIT $1 OFFSET $2"
        ))
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(to_internal)?;

        rows.iter().map(map_user).collect()
    }

    async fn update_role(
        &self,
        id: Uuid,
        expected: UserRole,
        role: UserRole,
    ) -> ServiceResult<User> {
        let mut tx = self.pool.begin().await.map_err(to_internal)?;
        let row = sqlx::query(&format!(
            "UPDATE users SET role = $2, updated_at = $3 WHERE id = $1 AND role = $4 AND NOT incident_blocked RETURNING {COLUMNS}"
        ))
        .bind(id)
        .bind(role.as_str())
        .bind(Utc::now())
        .bind(expected.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(to_internal)?
        .ok_or(ServiceError::UserNotFound(id))?;

        let mut user = map_user(&row)?;
        user.token_version = revoke_all_in(&mut tx, id, RevocationReason::RoleChanged, Utc::now())
            .await?
            .1;
        tx.commit().await.map_err(to_internal)?;
        Ok(user)
    }

    async fn update_active(
        &self,
        id: Uuid,
        expected: UserRole,
        is_active: bool,
    ) -> ServiceResult<User> {
        let mut tx = self.pool.begin().await.map_err(to_internal)?;
        let row = sqlx::query(&format!(
            "UPDATE users SET is_active = $2, updated_at = $3 WHERE id = $1 AND role = $4 AND NOT incident_blocked RETURNING {COLUMNS}"
        ))
        .bind(id)
        .bind(is_active)
        .bind(Utc::now())
        .bind(expected.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(to_internal)?
        .ok_or(ServiceError::UserNotFound(id))?;

        let mut user = map_user(&row)?;
        if !is_active {
            user.token_version = revoke_all_in(
                &mut tx,
                id,
                RevocationReason::AccountDeactivated,
                Utc::now(),
            )
            .await?
            .1;
        }
        tx.commit().await.map_err(to_internal)?;
        Ok(user)
    }

    async fn update_password_hash(
        &self,
        id: Uuid,
        password_hash: &str,
        expected_epoch: i64,
    ) -> ServiceResult<()> {
        let mut tx = self.pool.begin().await.map_err(to_internal)?;
        let result =
            sqlx::query("UPDATE users SET password_hash = $2, updated_at = $3 WHERE id = $1 AND NOT incident_blocked AND security_epoch=$4")
                .bind(id)
                .bind(password_hash)
                .bind(Utc::now()).bind(expected_epoch)
                .execute(&mut *tx)
                .await
                .map_err(to_internal)?;

        if result.rows_affected() == 0 {
            return Err(ServiceError::UserNotFound(id));
        }

        revoke_all_in(&mut tx, id, RevocationReason::PasswordChanged, Utc::now()).await?;
        tx.commit().await.map_err(to_internal)
    }
}
