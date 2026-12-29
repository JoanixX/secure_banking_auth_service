use sqlx::{Postgres, Transaction};
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use super::{Failure, Owner, Passkeys, Pending, Summary, LIMIT};

impl Passkeys {
    pub async fn list(&self, user: Uuid) -> Result<Vec<Summary>, Failure> {
        Ok(sqlx::query_as(
            "SELECT id,label,created_at FROM passkeys
             WHERE user_id=$1 AND rp_id=$2 AND revoked_at IS NULL ORDER BY created_at DESC",
        )
        .bind(user)
        .bind(&self.rp_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub(super) async fn exclusions(&self, user: Uuid) -> Result<Vec<Vec<u8>>, Failure> {
        Ok(sqlx::query_scalar(
            "SELECT credential_id FROM passkeys
             WHERE user_id=$1 AND rp_id=$2 AND revoked_at IS NULL",
        )
        .bind(user)
        .bind(&self.rp_id)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn lock_owner(&self, owner: Owner) -> Result<Transaction<'_, Postgres>, Failure> {
        let mut tx = self.pool.begin().await?;
        // Serialize changes for one account before counting credentials. Check
        // session liveness again after acquiring the account lock.
        sqlx::query(
            "SELECT id FROM users WHERE id=$1 AND is_active AND NOT incident_blocked
             AND role=$2 AND security_epoch=$3 AND token_version=$4 FOR UPDATE",
        )
        .bind(owner.user)
        .bind(owner.role.as_str())
        .bind(owner.epoch)
        .bind(owner.version)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Failure::SignedOut)?;
        sqlx::query(
            "SELECT id FROM browser_sessions WHERE id=$1 AND user_id=$2
             AND expires_at>clock_timestamp()
             AND last_seen>clock_timestamp()-interval '30 minutes' FOR SHARE",
        )
        .bind(owner.session)
        .bind(owner.user)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Failure::SignedOut)?;
        Ok(tx)
    }

    pub(super) async fn insert(
        &self,
        owner: Owner,
        transaction: Uuid,
        pending: Pending,
        passkey: Passkey,
    ) -> Result<Summary, Failure> {
        let mut tx = self.lock_owner(owner).await?;
        // The transaction UUID doubles as a durable single-use constraint,
        // including if Redis is restored from an earlier snapshot.
        let inserted = sqlx::query_as(
            "INSERT INTO passkeys(id,user_id,rp_id,credential_id,credential,label)
             SELECT $1,$2,$3,$4,$5,$6 WHERE $7>clock_timestamp() AND
               (SELECT count(*) FROM passkeys WHERE user_id=$2 AND rp_id=$3 AND revoked_at IS NULL)<$8
             ON CONFLICT DO NOTHING RETURNING id,label,created_at",
        )
        .bind(transaction)
        .bind(owner.user)
        .bind(&self.rp_id)
        .bind(passkey.cred_id())
        .bind(sqlx::types::Json(&passkey))
        .bind(pending.label)
        .bind(pending.expires)
        .bind(LIMIT as i64)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Failure::Conflict)?;
        tx.commit().await?;
        Ok(inserted)
    }

    pub async fn revoke(&self, owner: Owner, id: Uuid) -> Result<(), Failure> {
        let mut tx = self.lock_owner(owner).await?;
        sqlx::query(
            "UPDATE passkeys SET revoked_at=clock_timestamp(),revoked_by=$2
             WHERE id=$1 AND user_id=$2 AND rp_id=$3 AND revoked_at IS NULL RETURNING id",
        )
        .bind(id)
        .bind(owner.user)
        .bind(&self.rp_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Failure::NotFound)?;
        tx.commit().await?;
        Ok(())
    }
}
