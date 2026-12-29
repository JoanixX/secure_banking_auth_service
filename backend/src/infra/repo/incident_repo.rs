//! The incident row serializes decisions. Lock the team before using current
//! assignments and the subject before revoking any of its refresh chains.
use async_trait::async_trait;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::incidents::IncidentRepository;
use crate::domain::incident::{Decision, Incident};
use crate::domain::user::{User, UserRole};
use crate::infra::security::hashing;

pub struct PgIncidents(pub PgPool);

fn db(error: sqlx::Error) -> ServiceError {
    if error
        .as_database_error()
        .is_some_and(|e| e.is_unique_violation())
    {
        return ServiceError::Validation("an incident is already open".into());
    }
    ServiceError::Internal(error.into())
}

fn digest(raw: &str) -> String {
    hex::encode(Sha256::digest(format!("incident-recovery:{raw}")))
}

async fn audit(
    conn: &mut PgConnection,
    id: Uuid,
    actor: Option<Uuid>,
    action: &str,
    evidence: Option<Uuid>,
) -> ServiceResult<()> {
    sqlx::query("INSERT INTO security_audit(incident_id, actor_id, subject_id, action, evidence_id, votes, eligible)
        SELECT i.id,$2,i.subject_id,$3,$4,count(e.voted_at),count(e.user_id)
        FROM incidents i LEFT JOIN incident_electorate e ON i.id=e.incident_id
        WHERE i.id=$1 GROUP BY i.id")
        .bind(id).bind(actor).bind(action).bind(evidence).execute(conn).await.map_err(db)?;
    Ok(())
}

async fn lock_team(conn: &mut PgConnection, team: Uuid) -> ServiceResult<()> {
    sqlx::query("SELECT id FROM teams WHERE id=$1 FOR UPDATE")
        .bind(team)
        .fetch_optional(conn)
        .await
        .map_err(db)?
        .ok_or(ServiceError::AccessDenied)?;
    Ok(())
}

async fn verify_actor(conn: &mut PgConnection, actor: &User) -> ServiceResult<()> {
    sqlx::query(
        "SELECT 1 FROM users WHERE id=$1 AND role=$2 AND security_epoch=$3 AND token_version=$4
        AND is_active AND NOT incident_blocked FOR SHARE",
    )
    .bind(actor.id)
    .bind(actor.role.as_str())
    .bind(actor.security_epoch)
    .bind(actor.token_version)
    .fetch_optional(conn)
    .await
    .map_err(db)?
    .ok_or(ServiceError::AccessDenied)?;
    Ok(())
}

async fn summary(conn: &mut PgConnection, id: Uuid) -> ServiceResult<Incident> {
    sqlx::query_as(
        "SELECT i.*,count(e.user_id) AS eligible,count(e.voted_at) AS votes
        FROM incidents i LEFT JOIN incident_electorate e ON i.id=e.incident_id
        WHERE i.id=$1 GROUP BY i.id",
    )
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(db)?
    .ok_or(ServiceError::AccessDenied)
}

async fn advance(conn: &mut PgConnection, id: Uuid) -> ServiceResult<()> {
    let team: Uuid = sqlx::query_scalar("SELECT team_id FROM incidents WHERE id=$1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?
        .ok_or(ServiceError::AccessDenied)?;
    lock_team(conn, team).await?;
    let opened = sqlx::query(
        "UPDATE incidents SET status='voting',vote_until=deadline + interval '24 hours'
        WHERE id=$1 AND status='pending' AND deadline<=clock_timestamp()
        AND deadline + interval '24 hours' > clock_timestamp()",
    )
    .bind(id)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    if opened.rows_affected() == 1 {
        // A rotation preserves the family's original authentication time.
        sqlx::query(
            "INSERT INTO incident_electorate(incident_id,user_id,joined_at)
            SELECT i.id,m.user_id,m.joined_at FROM incidents i
            JOIN team_members m ON m.team_id=i.team_id JOIN users u ON u.id=m.user_id
            WHERE i.id=$1 AND u.is_active AND NOT u.incident_blocked AND u.role='user'
              AND m.user_id<>i.subject_id AND m.joined_at<i.opened_at
              AND EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.user_id=u.id
                AND r.used_at IS NULL AND r.revoked_at IS NULL AND r.expires_at>clock_timestamp()
                AND r.security_epoch=u.security_epoch
                AND EXISTS (SELECT 1 FROM refresh_tokens first_token
                  WHERE first_token.family_id=r.family_id AND first_token.user_id=r.user_id
                    AND first_token.issued_at<i.opened_at))",
        )
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(db)?;
        audit(conn, id, None, "voting", None).await?;
    }
    let expired = sqlx::query(
        "UPDATE incidents SET status='expired' WHERE id=$1 AND
        ((status='voting' AND vote_until<=clock_timestamp()) OR
         (status='pending' AND deadline + interval '24 hours'<=clock_timestamp()))",
    )
    .bind(id)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    if expired.rows_affected() == 1 {
        audit(conn, id, None, "expired", None).await?;
    }
    Ok(())
}

async fn suspend(conn: &mut PgConnection, case: &Incident, actor: Uuid) -> ServiceResult<()> {
    let changed = sqlx::query("UPDATE users SET incident_blocked=TRUE,security_epoch=security_epoch+1,
        updated_at=clock_timestamp() WHERE id=$1 AND role='user' AND is_active AND NOT incident_blocked")
        .bind(case.subject_id).execute(&mut *conn).await.map_err(db)?;
    if changed.rows_affected() != 1 {
        return Err(ServiceError::AccessDenied);
    }
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at=clock_timestamp(),revoked_reason='incident'
        WHERE user_id=$1 AND revoked_at IS NULL",
    )
    .bind(case.subject_id)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    sqlx::query(
        "UPDATE incidents SET status='suspended',suspended_at=clock_timestamp() WHERE id=$1",
    )
    .bind(case.id)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    audit(conn, case.id, Some(actor), "suspended", None).await
}

impl PgIncidents {
    pub async fn advance_due(&self) -> ServiceResult<()> {
        let mut tx = self.0.begin().await.map_err(db)?;
        let due = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM incidents WHERE
            (status='pending' AND deadline<=now()) OR (status='voting' AND vote_until<=now())
            ORDER BY deadline LIMIT 1 FOR UPDATE SKIP LOCKED",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        if let Some(id) = due {
            advance(&mut tx, id).await?;
        }
        tx.commit().await.map_err(db)
    }

    async fn current(&self, id: Uuid) -> ServiceResult<Transaction<'_, Postgres>> {
        let mut tx = self.0.begin().await.map_err(db)?;
        advance(&mut tx, id).await?;
        Ok(tx)
    }
}

#[async_trait]
impl IncidentRepository for PgIncidents {
    async fn report(
        &self,
        actor: &User,
        team: Uuid,
        subject: Uuid,
        evidence: Uuid,
    ) -> ServiceResult<Uuid> {
        if actor.id == subject || evidence.is_nil() {
            return Err(ServiceError::AccessDenied);
        }
        let mut tx = self.0.begin().await.map_err(db)?;
        lock_team(&mut tx, team).await?;
        verify_actor(&mut tx, actor).await?;
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO incidents(id,team_id,subject_id,manager_id,reporter_id,evidence_id)
            SELECT $1,a.team_id,u.id,a.manager_id,$4,$5 FROM team_assignments a
            JOIN users u ON u.id=a.subject_id JOIN users manager ON manager.id=a.manager_id
            WHERE a.team_id=$2 AND u.id=$3 AND u.is_active AND NOT u.incident_blocked AND u.role='user'
              AND manager.is_active AND NOT manager.incident_blocked
              AND EXISTS(SELECT 1 FROM team_members WHERE team_id=$2 AND user_id=$4)
            RETURNING id").bind(id).bind(team).bind(subject).bind(actor.id).bind(evidence)
            .fetch_optional(&mut *tx).await.map_err(db)?.ok_or(ServiceError::AccessDenied)?;
        audit(&mut tx, id, Some(actor.id), "reported", Some(evidence)).await?;
        tx.commit().await.map_err(db)?;
        Ok(id)
    }

    async fn view(&self, actor: Uuid, id: Uuid) -> ServiceResult<Incident> {
        let mut tx = self.current(id).await?;
        sqlx::query("SELECT 1 FROM incidents i JOIN users u ON u.id=$2
            WHERE i.id=$1 AND u.is_active AND NOT u.incident_blocked AND
            (u.role='super_admin' OR u.id=i.subject_id OR EXISTS (
              SELECT 1 FROM team_members m WHERE m.team_id=i.team_id AND m.user_id=u.id AND
              (i.reporter_id=u.id OR EXISTS(SELECT 1 FROM team_assignments a WHERE a.team_id=m.team_id
                  AND a.subject_id=i.subject_id AND a.manager_id=u.id AND i.manager_id=u.id)
              OR EXISTS(SELECT 1 FROM incident_electorate e WHERE e.incident_id=i.id
                  AND e.user_id=u.id AND e.joined_at=m.joined_at))))")
            .bind(id).bind(actor).fetch_optional(&mut *tx).await.map_err(db)?.ok_or(ServiceError::AccessDenied)?;
        let case = summary(&mut tx, id).await?;
        audit(&mut tx, id, Some(actor), "viewed", None).await?;
        tx.commit().await.map_err(db)?;
        Ok(case)
    }

    async fn decide(
        &self,
        actor: &User,
        id: Uuid,
        action: Decision,
        review: Option<Uuid>,
    ) -> ServiceResult<Option<String>> {
        let mut tx = self.current(id).await?;
        verify_actor(&mut tx, actor).await?;
        let case = summary(&mut tx, id).await?;
        if case.subject_id == actor.id {
            return Err(ServiceError::AccessDenied);
        }
        let reviewer = actor.role == UserRole::SuperAdmin;
        let mut secret = None;
        match action {
            Decision::Vote if case.status == "voting" => {
                sqlx::query("UPDATE incident_electorate e SET voted_at=clock_timestamp()
                    FROM team_members m, incidents i WHERE e.incident_id=$1 AND e.user_id=$2
                    AND e.voted_at IS NULL AND m.team_id=i.team_id AND m.user_id=e.user_id
                    AND i.id=e.incident_id AND m.joined_at=e.joined_at AND i.vote_until>clock_timestamp()
                    AND EXISTS (SELECT 1 FROM team_members WHERE team_id=i.team_id AND user_id=i.subject_id)
                    RETURNING e.user_id")
                    .bind(id).bind(actor.id).fetch_optional(&mut *tx).await.map_err(db)?.ok_or(ServiceError::AccessDenied)?;
                audit(&mut tx, id, Some(actor.id), "vote", None).await?;
                if summary(&mut tx, id).await?.quorum() {
                    suspend(&mut tx, &case, actor.id).await?;
                }
            }
            Decision::Suspend | Decision::Dismiss
                if case.status == "pending" || (reviewer && case.status == "voting") =>
            {
                if !reviewer {
                    sqlx::query(
                        "SELECT 1 FROM team_assignments a JOIN incidents i ON i.team_id=a.team_id
                        AND i.manager_id=a.manager_id AND i.subject_id=a.subject_id
                        WHERE i.id=$1 AND i.manager_id=$2 AND i.deadline>clock_timestamp()",
                    )
                    .bind(id)
                    .bind(actor.id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(db)?
                    .ok_or(ServiceError::AccessDenied)?;
                }
                if matches!(action, Decision::Suspend) {
                    suspend(&mut tx, &case, actor.id).await?;
                } else {
                    sqlx::query("UPDATE incidents SET status='dismissed' WHERE id=$1")
                        .bind(id)
                        .execute(&mut *tx)
                        .await
                        .map_err(db)?;
                    audit(&mut tx, id, Some(actor.id), "dismissed", None).await?;
                }
            }
            Decision::AuthorizeRecovery if reviewer && case.status == "suspended" => {
                let reference = review
                    .filter(|r| !r.is_nil())
                    .ok_or(ServiceError::AccessDenied)?;
                let mut bytes = [0u8; 32];
                OsRng.fill_bytes(&mut bytes);
                let raw = hex::encode(bytes);
                sqlx::query("UPDATE incidents SET recovery_hash=$2,recovery_until=clock_timestamp()+interval '10 minutes' WHERE id=$1")
                    .bind(id).bind(digest(&raw)).execute(&mut *tx).await.map_err(db)?;
                audit(
                    &mut tx,
                    id,
                    Some(actor.id),
                    "recovery_authorized",
                    Some(reference),
                )
                .await?;
                secret = Some(raw);
            }
            _ => return Err(ServiceError::AccessDenied),
        }
        tx.commit().await.map_err(db)?;
        Ok(secret)
    }

    async fn recover(&self, code: &str, new_password: String) -> ServiceResult<()> {
        let hash = digest(code);
        let mut tx = self.0.begin().await.map_err(db)?;
        let (id, subject): (Uuid, Uuid) = sqlx::query_as(
            "SELECT id,subject_id FROM incidents
            WHERE status='suspended' AND recovery_hash=$1 AND recovery_until>now() FOR UPDATE",
        )
        .bind(&hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or(ServiceError::InvalidCredentials)?;
        let old: String = sqlx::query_scalar(
            "SELECT password_hash FROM users WHERE id=$1 AND incident_blocked
            AND is_active AND role='user' FOR UPDATE",
        )
        .bind(subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or(ServiceError::AccessDenied)?;
        let replacement = tokio::task::spawn_blocking(move || -> ServiceResult<String> {
            if hashing::verify_password(&new_password, &old)? {
                return Err(ServiceError::Validation(
                    "choose a different password".into(),
                ));
            }
            Ok(hashing::hash_password(&new_password)?)
        })
        .await
        .map_err(anyhow::Error::from)??;
        sqlx::query(
            "UPDATE incidents SET status='recovered',recovery_hash=NULL,recovery_until=NULL
            WHERE id=$1 AND recovery_until>clock_timestamp() RETURNING id",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or(ServiceError::InvalidCredentials)?;
        sqlx::query(
            "UPDATE users SET incident_blocked=FALSE,security_epoch=security_epoch+1,
            password_hash=$2,updated_at=clock_timestamp() WHERE id=$1",
        )
        .bind(subject)
        .bind(replacement)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        audit(&mut tx, id, None, "recovered", None).await?;
        tx.commit().await.map_err(db)
    }
}
