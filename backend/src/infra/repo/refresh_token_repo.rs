use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::RefreshTokenRepository;
use crate::domain::session::{RefreshTokenRecord, RevocationReason};

pub struct PgRefreshTokenRepository {
    pool: PgPool,
}

impl PgRefreshTokenRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

const COLUMNS: &str =
    "id, user_id, family_id, mfa_verified, security_epoch, token_hash, issued_at, expires_at, used_at, \
                       revoked_at, revoked_reason, replaced_by";

fn map_record(row: &PgRow) -> ServiceResult<RefreshTokenRecord> {
    Ok(RefreshTokenRecord {
        id: row.try_get("id").map_err(to_internal)?,
        user_id: row.try_get("user_id").map_err(to_internal)?,
        security_epoch: row.try_get("security_epoch").map_err(to_internal)?,
        mfa_verified: row.try_get("mfa_verified").map_err(to_internal)?,
        family_id: row.try_get("family_id").map_err(to_internal)?,
        token_hash: row.try_get("token_hash").map_err(to_internal)?,
        issued_at: row.try_get("issued_at").map_err(to_internal)?,
        expires_at: row.try_get("expires_at").map_err(to_internal)?,
        used_at: row.try_get("used_at").map_err(to_internal)?,
        revoked_at: row.try_get("revoked_at").map_err(to_internal)?,
        revoked_reason: row.try_get("revoked_reason").map_err(to_internal)?,
        replaced_by: row.try_get("replaced_by").map_err(to_internal)?,
    })
}

fn to_internal(error: sqlx::Error) -> ServiceError {
    ServiceError::Internal(anyhow::Error::new(error))
}

// Lock the account before touching a family, in the same order as suspension.
async fn check_epoch(
    tx: &mut sqlx::PgConnection,
    record: &RefreshTokenRecord,
    expected_version: Option<i64>,
) -> ServiceResult<()> {
    sqlx::query("SELECT 1 FROM users WHERE id=$1 AND security_epoch=$2 AND is_active AND NOT incident_blocked AND ($3::bigint IS NULL OR token_version=$3) FOR SHARE")
        .bind(record.user_id).bind(record.security_epoch).bind(expected_version).fetch_optional(tx).await
        .map_err(to_internal)?.ok_or(ServiceError::TokenRevoked)?;
    Ok(())
}

#[async_trait]
impl RefreshTokenRepository for PgRefreshTokenRepository {
    async fn insert(
        &self,
        record: &RefreshTokenRecord,
        expected_version: i64,
    ) -> ServiceResult<()> {
        let mut tx = self.pool.begin().await.map_err(to_internal)?;
        check_epoch(&mut tx, record, Some(expected_version)).await?;
        sqlx::query(
            "INSERT INTO refresh_tokens
                 (id, user_id, family_id, mfa_verified, security_epoch, token_hash, issued_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(record.id)
        .bind(record.user_id)
        .bind(record.family_id)
        .bind(record.mfa_verified)
        .bind(record.security_epoch)
        .bind(&record.token_hash)
        .bind(record.issued_at)
        .bind(record.expires_at)
        .execute(&mut *tx)
        .await
        .map_err(to_internal)?;
        tx.commit().await.map_err(to_internal)?;

        Ok(())
    }

    async fn find_by_hash(&self, token_hash: &str) -> ServiceResult<Option<RefreshTokenRecord>> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM refresh_tokens WHERE token_hash = $1"
        ))
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(to_internal)?;

        row.as_ref().map(map_record).transpose()
    }

    /// Consume one token and issue its successor as a single unit.
    ///
    /// The `used_at IS NULL` predicate in the UPDATE is what makes rotation
    /// safe under concurrency: two simultaneous refreshes of the same token
    /// both reach this statement, but only one of them updates a row. The other
    /// gets `false` back and is handled as a reuse. Doing the check in Rust and
    /// the write afterwards would leave a window where both could win.
    async fn rotate(&self, id: Uuid, successor: &RefreshTokenRecord) -> ServiceResult<bool> {
        let mut tx = self.pool.begin().await.map_err(to_internal)?;

        check_epoch(&mut tx, successor, None).await?;
        let consumed = sqlx::query(
            "UPDATE refresh_tokens
                SET used_at = $2, replaced_by = $3
              WHERE id = $1
                AND used_at IS NULL
                AND revoked_at IS NULL
                AND expires_at > $2",
        )
        .bind(id)
        .bind(Utc::now())
        .bind(successor.id)
        .execute(&mut *tx)
        .await
        .map_err(to_internal)?;

        if consumed.rows_affected() == 0 {
            tx.rollback().await.map_err(to_internal)?;
            return Ok(false);
        }

        sqlx::query(
            "INSERT INTO refresh_tokens
                 (id, user_id, family_id, mfa_verified, security_epoch, token_hash, issued_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(successor.id)
        .bind(successor.user_id)
        .bind(successor.family_id)
        .bind(successor.mfa_verified)
        .bind(successor.security_epoch)
        .bind(&successor.token_hash)
        .bind(successor.issued_at)
        .bind(successor.expires_at)
        .execute(&mut *tx)
        .await
        .map_err(to_internal)?;

        tx.commit().await.map_err(to_internal)?;
        Ok(true)
    }

    async fn revoke_family(
        &self,
        family_id: Uuid,
        reason: RevocationReason,
        at: DateTime<Utc>,
    ) -> ServiceResult<u64> {
        let mut tx = self.pool.begin().await.map_err(to_internal)?;
        // Lock the account before the family so rotation cannot insert a
        // successor outside the UPDATE snapshot while we burn the chain.
        let owner = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM users WHERE id=(
                SELECT user_id FROM refresh_tokens WHERE family_id=$1 LIMIT 1
             ) FOR UPDATE",
        )
        .bind(family_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(to_internal)?;
        let Some(owner) = owner else { return Ok(0) };
        let result = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at=$2, revoked_reason=$3
             WHERE family_id=$1 AND user_id=$4 AND revoked_at IS NULL",
        )
        .bind(family_id)
        .bind(at)
        .bind(reason.as_str())
        .bind(owner)
        .execute(&mut *tx)
        .await
        .map_err(to_internal)?;
        if result.rows_affected() > 0 && reason == RevocationReason::ReuseDetected {
            advance(&mut tx, owner, reason).await?;
        }
        tx.commit().await.map_err(to_internal)?;
        Ok(result.rows_affected())
    }

    async fn revoke_all_for_user(
        &self,
        user_id: Uuid,
        reason: RevocationReason,
        at: DateTime<Utc>,
    ) -> ServiceResult<u64> {
        let mut tx = self.pool.begin().await.map_err(to_internal)?;
        let (count, _) = revoke_all_in(&mut tx, user_id, reason, at).await?;
        tx.commit().await.map_err(to_internal)?;
        Ok(count)
    }

    async fn list_for_user(&self, user_id: Uuid) -> ServiceResult<Vec<RefreshTokenRecord>> {
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM refresh_tokens WHERE user_id = $1 ORDER BY issued_at DESC"
        ))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(to_internal)?;

        rows.iter().map(map_record).collect()
    }
}

async fn advance(
    conn: &mut sqlx::PgConnection,
    user_id: Uuid,
    reason: RevocationReason,
) -> ServiceResult<i64> {
    sqlx::query_scalar(
        "WITH advanced AS (
             UPDATE users SET token_version=token_version+1 WHERE id=$1
             RETURNING id,token_version
         ), queued AS (
             INSERT INTO revocation_outbox(user_id,version)
             SELECT id,token_version FROM advanced RETURNING user_id,version
         )
         INSERT INTO security_audit(subject_id,action,token_version)
         SELECT user_id,'revision.' || $2,version FROM queued RETURNING token_version",
    )
    .bind(user_id)
    .bind(reason.as_str())
    .fetch_optional(conn)
    .await
    .map_err(to_internal)?
    .ok_or(ServiceError::UserNotFound(user_id))
}

/// Allow a sensitive action to include both ledgers in its own transaction.
pub(crate) async fn revoke_all_in(
    conn: &mut sqlx::PgConnection,
    user_id: Uuid,
    reason: RevocationReason,
    at: DateTime<Utc>,
) -> ServiceResult<(u64, i64)> {
    let version = advance(conn, user_id, reason).await?;
    let result = sqlx::query(
        "UPDATE refresh_tokens
                SET revoked_at = $2, revoked_reason = $3
              WHERE user_id = $1
                AND revoked_at IS NULL",
    )
    .bind(user_id)
    .bind(at)
    .bind(reason.as_str())
    .execute(&mut *conn)
    .await
    .map_err(to_internal)?;

    let delegated = sqlx::query(
        "UPDATE oauth_sessions SET revoked_reason=$2 WHERE user_id=$1 AND revoked_reason IS NULL",
    )
    .bind(user_id)
    .bind(reason.as_str())
    .execute(&mut *conn)
    .await
    .map_err(to_internal)?;
    Ok((result.rows_affected() + delegated.rows_affected(), version))
}
