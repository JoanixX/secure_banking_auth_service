//! A verification authorizes one withdrawal, never a new session or a
//! reusable elevation. Both requests derive the actor from the live browser.
use std::net::IpAddr;

use chrono::Utc;
use serde_json::Value;
use uuid::Uuid;

use super::{login::Ceremony, Owner, Passkeys};
use crate::{
    core::error::{ServiceError, ServiceResult},
    domain::session::RevocationReason,
    infra::repo::refresh_token_repo::revoke_all_in,
};

impl Passkeys {
    pub(crate) async fn begin_revocation(
        &self,
        actor: Owner,
        target: Uuid,
        peer: IpAddr,
        secret: &str,
    ) -> ServiceResult<Value> {
        self.begin_assertion(Ceremony::RevokeSessions(actor, target), peer, secret)
            .await
    }

    pub(crate) async fn revoke_sessions(
        &self,
        actor: Owner,
        target: Uuid,
        transaction: Uuid,
        credential: Value,
    ) -> ServiceResult<()> {
        let proof = self
            .verify_assertion(
                Ceremony::RevokeSessions(actor, target),
                transaction,
                credential,
            )
            .await?;
        if proof.user() != actor.user || actor.user == target {
            return Err(ServiceError::InvalidCredentials);
        }
        let mut tx = self.pool.begin().await.map_err(anyhow::Error::from)?;
        // Lock in a consistent order even when two operators target each
        // other. A cached grant alone cannot authorize this write.
        let accounts = sqlx::query(
            "SELECT id FROM users WHERE
              (id=$1 AND role=$2 AND security_epoch=$3 AND token_version=$5 AND is_active AND NOT incident_blocked)
              OR (id=$4 AND role <> 'super_admin') ORDER BY id FOR UPDATE",
        )
        .bind(actor.user)
        .bind(actor.role.as_str())
        .bind(actor.epoch)
        .bind(target)
        .bind(actor.version)
        .fetch_all(&mut *tx)
        .await
        .map_err(anyhow::Error::from)?;
        if accounts.len() != 2 {
            return Err(ServiceError::AccessDenied);
        }
        sqlx::query(
            "SELECT b.id FROM browser_sessions b JOIN role_permissions p ON p.role=$3
             WHERE b.id=$1 AND b.user_id=$2 AND p.permission='sessions:revoke'
               AND b.expires_at>clock_timestamp()
               AND b.last_seen>clock_timestamp()-interval '30 minutes' FOR SHARE OF b,p",
        )
        .bind(actor.session)
        .bind(actor.user)
        .bind(actor.role.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(anyhow::Error::from)?
        .ok_or(ServiceError::AccessDenied)?;
        proof.update_key(&mut tx, actor.user).await?;
        sqlx::query(
            "INSERT INTO security_audit(subject_id,actor_id,action,evidence_id)
             VALUES($1,$2,'passkey.sessions_revoked',$3)
             ON CONFLICT DO NOTHING RETURNING sequence",
        )
        .bind(target)
        .bind(actor.user)
        .bind(transaction)
        .fetch_optional(&mut *tx)
        .await
        .map_err(anyhow::Error::from)?
        .ok_or(ServiceError::InvalidCredentials)?;
        revoke_all_in(&mut tx, target, RevocationReason::AdminRevoked, Utc::now()).await?;
        tx.commit().await.map_err(anyhow::Error::from)?;
        Ok(())
    }
}
