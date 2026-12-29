//! One durable family per consented client session. Redis can deny a
//! session, but cannot restore a revoked family or a spent credential.
use anyhow::Result;
use chrono::{DateTime, Utc};
use redis::AsyncCommands;
use sqlx::{types::Json, PgConnection};
use uuid::Uuid;

use super::{Client, Provider};
use crate::domain::oidc::{digest, random_token, Grant};

#[derive(sqlx::FromRow)]
pub(crate) struct Family {
    id: Uuid,
    pub sid: String,
    pub grant_data: Json<Grant>,
    pub expires_at: DateTime<Utc>,
}

async fn successor(db: &mut PgConnection, id: Uuid) -> Result<String> {
    let raw = format!("ort_{}", random_token());
    sqlx::query("INSERT INTO oauth_refresh_tokens(token_hash,session_id) VALUES ($1,$2)")
        .bind(digest(&raw))
        .bind(id)
        .execute(db)
        .await?;
    Ok(raw)
}

impl Provider {
    pub(crate) async fn start_family(
        &self,
        issuer: &str,
        client: &Client,
        sid: &str,
        grant: &Grant,
        days: i64,
    ) -> Result<Option<String>> {
        let seconds = days.min(7) * 86400;
        // EXPIRE only extends an existing marker. A racing code replay
        // deletes it permanently, including during family creation.
        let mut cache = self.cache.get_multiplexed_async_connection().await?;
        let live: bool = cache.expire(format!("oidc:live:{sid}"), seconds).await?;
        if !live {
            return Ok(None);
        }
        let mut stored = grant.clone();
        stored.nonce = None;
        let mut tx = self.pool.begin().await?;
        let id = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO oauth_sessions (sid,issuer,client_id,user_id,grant_data,idle_until,expires_at)
             SELECT $1,$2,c.id,u.id,$5,now()+interval '24 hours',now()+$6*interval '1 second'
             FROM oauth_clients c CROSS JOIN users u
             WHERE c.id=$3 AND c.disabled_at IS NULL AND u.id=$4 AND u.is_active
                AND NOT u.incident_blocked AND u.security_epoch=$7 AND u.role=$8 AND u.token_version=$9
             FOR SHARE OF c,u ON CONFLICT (sid) DO NOTHING RETURNING id")
            .bind(sid).bind(issuer).bind(client.id).bind(grant.sub).bind(Json(stored))
            .bind(seconds as f64).bind(grant.security_epoch).bind(grant.role.as_str()).bind(grant.ver)
            .fetch_optional(&mut *tx).await?;
        let Some(id) = id else { return Ok(None) };
        // Serialize initial consent with team edits. A withdrawal that has
        // already committed must win even if the handler saw the old grant.
        if grant.scope.split(' ').any(|s| s.starts_with("payments:")) {
            let approve = grant.scope.split(' ').any(|s| s == "payments:approve");
            let allowed = sqlx::query(
                "SELECT 1 FROM team_assignments WHERE team_id=$1 AND subject_id=$2
                 AND (access_role='approver' OR (access_role='viewer' AND NOT $3))
                 FOR SHARE",
            )
            .bind(client.team_id)
            .bind(grant.sub)
            .bind(approve)
            .fetch_optional(&mut *tx)
            .await?;
            if allowed.is_none() {
                return Ok(None);
            }
        }
        let token = successor(&mut tx, id).await?;
        tx.commit().await?;
        Ok(Some(token))
    }

    pub(crate) async fn family(
        &self,
        issuer: &str,
        client: Uuid,
        raw: &str,
    ) -> Result<Option<Family>> {
        Ok(sqlx::query_as(
            "SELECT s.id,s.sid,s.grant_data,s.expires_at FROM oauth_sessions s
             JOIN oauth_refresh_tokens r ON s.id=r.session_id
             WHERE r.token_hash=$1 AND s.client_id=$2 AND s.issuer=$3
               AND s.revoked_reason IS NULL AND s.idle_until>clock_timestamp()",
        )
        .bind(digest(raw))
        .bind(client)
        .bind(issuer)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub(crate) async fn rotate_refresh(
        &self,
        family: &Family,
        raw: &str,
    ) -> Result<Option<String>> {
        let mut tx = self.pool.begin().await?;
        // Match the team -> subject -> family order of incident handling.
        // Inserting a replay case takes foreign key locks on those parents.
        sqlx::query(
            "SELECT t.id FROM teams t JOIN oauth_clients c ON c.team_id=t.id
                     JOIN oauth_sessions s ON s.client_id=c.id WHERE s.id=$1 FOR SHARE OF t",
        )
        .bind(family.id)
        .fetch_optional(&mut *tx)
        .await?;
        if sqlx::query("SELECT id FROM users WHERE id=$1 AND token_version=$2 FOR SHARE")
            .bind(family.grant_data.sub)
            .bind(family.grant_data.ver)
            .fetch_optional(&mut *tx)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        // Lock the family before looking at the spent flag. A concurrent
        // exchange must observe the winning transaction's successor.
        let active: bool = sqlx::query_scalar(
            "SELECT revoked_reason IS NULL AND idle_until>clock_timestamp()
             FROM oauth_sessions WHERE id=$1 FOR UPDATE",
        )
        .bind(family.id)
        .fetch_one(&mut *tx)
        .await?;
        if !active {
            return Ok(None);
        }
        let changed = sqlx::query(
            "UPDATE oauth_refresh_tokens SET used_at=clock_timestamp()
             WHERE token_hash=$1 AND session_id=$2 AND used_at IS NULL",
        )
        .bind(digest(raw))
        .bind(family.id)
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() == 0 {
            sqlx::query("UPDATE oauth_sessions SET revoked_reason='reuse_detected' WHERE id=$1")
                .bind(family.id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            tracing::warn!(family=%family.id,"OAuth refresh replay revoked a session");
            return Ok(None);
        }
        let extended = sqlx::query(
            "UPDATE oauth_sessions SET idle_until=LEAST(expires_at,clock_timestamp()+interval '24 hours')
             WHERE id=$1 AND idle_until>clock_timestamp()")
            .bind(family.id).execute(&mut *tx).await?;
        if extended.rows_affected() == 0 {
            return Ok(None);
        }
        let token = successor(&mut tx, family.id).await?;
        tx.commit().await?;
        Ok(Some(token))
    }

    pub(crate) async fn revoke_refresh(&self, issuer: &str, client: Uuid, raw: &str) -> Result<()> {
        sqlx::query(
            "UPDATE oauth_sessions s SET revoked_reason='client_revoked'
             FROM oauth_refresh_tokens r WHERE r.session_id=s.id AND r.token_hash=$1
             AND s.client_id=$2 AND s.issuer=$3 AND s.revoked_reason IS NULL",
        )
        .bind(digest(raw))
        .bind(client)
        .bind(issuer)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub(crate) async fn family_active(
        &self,
        issuer: &str,
        client: Uuid,
        sid: &str,
    ) -> Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM oauth_sessions WHERE sid=$1 AND issuer=$2
             AND client_id=$3 AND revoked_reason IS NULL AND idle_until>clock_timestamp())",
        )
        .bind(sid)
        .bind(issuer)
        .bind(client)
        .fetch_one(&self.pool)
        .await?)
    }
}
