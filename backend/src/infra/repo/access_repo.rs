use async_trait::async_trait;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::access::AccessRepository;
use crate::domain::access::{
    AccessRole, Actor, Application, Member, Membership, NamedResource, Scope, TeamAccess,
};
use crate::domain::user::UserRole;

pub struct PgAccessRepository {
    pool: PgPool,
}

fn database_error(error: sqlx::Error) -> ServiceError {
    if let sqlx::Error::Database(db) = &error {
        if db.is_unique_violation() {
            return ServiceError::Validation("name or assignment already in use".into());
        }
        if db.is_foreign_key_violation() {
            return ServiceError::Validation("unknown application or team member".into());
        }
    }
    ServiceError::Internal(error.into())
}

fn stored_role(value: &str) -> ServiceResult<AccessRole> {
    match value {
        "none" => Ok(AccessRole::None),
        "viewer" => Ok(AccessRole::Viewer),
        "approver" => Ok(AccessRole::Approver),
        _ => Err(ServiceError::Internal(anyhow::anyhow!(
            "unknown application role"
        ))),
    }
}

impl PgAccessRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn begin(&self, actor: Actor) -> ServiceResult<Transaction<'_, Postgres>> {
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        sqlx::query("SELECT id FROM users WHERE id = $1 AND role = $2 AND is_active AND NOT incident_blocked FOR SHARE")
            .bind(actor.id)
            .bind(actor.role.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_error)?
            .ok_or(ServiceError::AccessDenied)?;
        Ok(tx)
    }

    // All writers take this lock before reading membership or changing a grant.
    // A queued write sees the latest committed assignments after acquiring it.
    async fn lock_team(
        &self,
        actor: Actor,
        scope: Scope,
    ) -> ServiceResult<Transaction<'_, Postgres>> {
        let mut tx = self.begin(actor).await?;
        // Keep the actor local to this transaction, including cascades.
        sqlx::query("SELECT set_config('bank.team_actor', $1, true)")
            .bind(actor.id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
        sqlx::query("SELECT id FROM teams WHERE id = $1 AND application_id = $2 FOR UPDATE")
            .bind(scope.team_id)
            .bind(scope.application_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_error)?
            .ok_or(ServiceError::AccessDenied)?;
        Ok(tx)
    }
}

#[async_trait]
impl AccessRepository for PgAccessRepository {
    async fn applications(&self, actor: Actor) -> ServiceResult<Vec<Application>> {
        let mut tx = self.begin(actor).await?;
        let rows = sqlx::query_as::<_, (Uuid, String, Option<Uuid>, Option<String>)>(
            "SELECT a.id, a.name, t.id, t.name
             FROM applications a LEFT JOIN teams t ON t.application_id = a.id
             ORDER BY a.name, t.name",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(database_error)?;
        tx.commit().await.map_err(database_error)?;
        let mut apps = Vec::new();
        for group in rows.chunk_by(|a, b| a.0 == b.0) {
            let teams = group
                .iter()
                .filter_map(|(_, _, id, name)| {
                    Some(NamedResource {
                        id: (*id)?,
                        name: name.clone()?,
                    })
                })
                .collect();
            apps.push(Application {
                id: group[0].0,
                name: group[0].1.clone(),
                teams,
            });
        }
        Ok(apps)
    }

    async fn create_application(&self, actor: Actor, name: &str) -> ServiceResult<NamedResource> {
        let mut tx = self.begin(actor).await?;
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO applications (id, name) VALUES ($1, $2)")
            .bind(id)
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
        tx.commit().await.map_err(database_error)?;
        Ok(NamedResource {
            id,
            name: name.into(),
        })
    }

    async fn create_team(
        &self,
        actor: Actor,
        application: Uuid,
        name: &str,
    ) -> ServiceResult<NamedResource> {
        let mut tx = self.begin(actor).await?;
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO teams (id, application_id, name) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(application)
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
        tx.commit().await.map_err(database_error)?;
        Ok(NamedResource {
            id,
            name: name.into(),
        })
    }

    async fn set_membership(
        &self,
        actor: Actor,
        scope: Scope,
        users: &[Uuid],
        membership: Membership,
    ) -> ServiceResult<()> {
        let mut tx = self.lock_team(actor, scope).await?;
        let manager = membership == Membership::Manager;
        if membership != Membership::Absent {
            let valid = sqlx::query(
                "SELECT id FROM users WHERE id = ANY($1) AND role = 'user'
                 AND is_active AND NOT incident_blocked ORDER BY id FOR SHARE",
            )
            .bind(users)
            .fetch_all(&mut *tx)
            .await
            .map_err(database_error)?;
            if valid.len() != users.len() {
                return Err(ServiceError::Validation(
                    "membership requires active user accounts".into(),
                ));
            }
        }
        // Preserve assignments for an identical PUT. Role changes cascade
        // through both sides of the assignment before creating a fresh seat.
        sqlx::query(
            "DELETE FROM team_members WHERE team_id = $1 AND user_id = ANY($2)
             AND ($3 OR is_manager <> $4)",
        )
        .bind(scope.team_id)
        .bind(users)
        .bind(membership == Membership::Absent)
        .bind(manager)
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
        if membership != Membership::Absent {
            sqlx::query(
                "INSERT INTO team_members (team_id, user_id, is_manager)
                 SELECT $1, id, $3 FROM unnest($2::uuid[]) AS id ON CONFLICT DO NOTHING",
            )
            .bind(scope.team_id)
            .bind(users)
            .bind(manager)
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
        }
        tx.commit().await.map_err(database_error)
    }

    async fn replace_assignments(
        &self,
        actor: Actor,
        scope: Scope,
        manager: Uuid,
        subjects: &[Uuid],
    ) -> ServiceResult<()> {
        let mut tx = self.lock_team(actor, scope).await?;
        let valid = sqlx::query_scalar::<_, Uuid>(
            "SELECT m.user_id FROM team_members m JOIN users u ON u.id = m.user_id
             WHERE m.team_id = $1 AND u.is_active AND NOT u.incident_blocked AND u.role = 'user'
               AND ((m.user_id = $2 AND m.is_manager) OR (m.user_id = ANY($3) AND NOT m.is_manager))
             ORDER BY m.user_id FOR SHARE OF u",
        )
        .bind(scope.team_id)
        .bind(manager)
        .bind(subjects)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_error)?;
        if valid.len() != subjects.len() + 1 {
            return Err(ServiceError::Validation(
                "expected a manager and members of this team".into(),
            ));
        }
        sqlx::query(
            "DELETE FROM team_assignments
             WHERE team_id = $1 AND manager_id = $2 AND NOT (subject_id = ANY($3))",
        )
        .bind(scope.team_id)
        .bind(manager)
        .bind(subjects)
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
        // Keep the access role of retained subjects. A different manager's
        // assignment conflicts and rolls back the entire replacement.
        sqlx::query(
            "INSERT INTO team_assignments (team_id, manager_id, subject_id)
             SELECT $1, $2, candidate FROM unnest($3::uuid[]) candidate
             WHERE NOT EXISTS (SELECT 1 FROM team_assignments
                 WHERE team_id = $1 AND manager_id = $2 AND subject_id = candidate)",
        )
        .bind(scope.team_id)
        .bind(manager)
        .bind(subjects)
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
        tx.commit().await.map_err(database_error)
    }

    async fn set_access(
        &self,
        actor: Actor,
        scope: Scope,
        users: &[Uuid],
        role: AccessRole,
    ) -> ServiceResult<()> {
        let mut tx = self.lock_team(actor, scope).await?;
        let updated = sqlx::query(
            "UPDATE team_assignments a SET access_role = $4
             FROM team_members manager, team_members subject, users u
             WHERE a.team_id = $1 AND a.manager_id = $2 AND a.subject_id = ANY($3)
               AND manager.team_id = a.team_id AND manager.user_id = a.manager_id AND manager.is_manager
               AND subject.team_id = a.team_id AND subject.user_id = a.subject_id AND NOT subject.is_manager
               AND u.id = a.subject_id AND u.is_active AND NOT u.incident_blocked AND u.role = 'user'",
        )
        .bind(scope.team_id)
        .bind(actor.id)
        .bind(users)
        .bind(role.as_str())
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
        // Any missing or foreign assignment rolls back even the matching rows.
        if updated.rows_affected() != users.len() as u64 {
            return Err(ServiceError::AccessDenied);
        }
        tx.commit().await.map_err(database_error)
    }

    async fn members(&self, actor: Actor, scope: Scope) -> ServiceResult<Vec<Member>> {
        let mut tx = self.begin(actor).await?;
        let all = actor.role == UserRole::SuperAdmin;
        sqlx::query(
            "SELECT t.id FROM teams t WHERE t.id = $1 AND t.application_id = $2
             AND ($3 OR EXISTS (SELECT 1 FROM team_members m
                 WHERE m.team_id = t.id AND m.user_id = $4 AND m.is_manager))
             FOR SHARE OF t",
        )
        .bind(scope.team_id)
        .bind(scope.application_id)
        .bind(all)
        .bind(actor.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_error)?
        .ok_or(ServiceError::AccessDenied)?;
        let rows = sqlx::query_as::<_, (Uuid, String, bool, Option<Uuid>, String)>(
            "SELECT m.user_id, u.email, m.is_manager, a.manager_id, COALESCE(a.access_role, 'none')
             FROM team_members m JOIN users u ON u.id = m.user_id
             LEFT JOIN team_assignments a ON a.team_id = m.team_id AND a.subject_id = m.user_id
             WHERE m.team_id = $1 AND ($2 OR a.manager_id = $3) ORDER BY u.email",
        )
        .bind(scope.team_id)
        .bind(all)
        .bind(actor.id)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_error)?;
        tx.commit().await.map_err(database_error)?;
        rows.into_iter()
            .map(|(user_id, email, is_manager, manager_id, role)| {
                Ok(Member {
                    user_id,
                    email,
                    is_manager,
                    manager_id,
                    access_role: stored_role(&role)?,
                })
            })
            .collect()
    }

    async fn my_access(
        &self,
        actor: Actor,
        scope: Option<Scope>,
    ) -> ServiceResult<Vec<TeamAccess>> {
        let rows = sqlx::query_as::<_, (Uuid, String, Uuid, String, bool, String)>(
            "SELECT app.id, app.name, t.id, t.name, m.is_manager, COALESCE(a.access_role, 'none')
             FROM team_members m JOIN teams t ON t.id = m.team_id
             JOIN applications app ON app.id = t.application_id
             JOIN users u ON u.id = m.user_id
             LEFT JOIN team_assignments a ON a.team_id = t.id AND a.subject_id = m.user_id
             WHERE m.user_id = $1 AND u.is_active AND NOT u.incident_blocked AND u.role = $2
               AND ($3::uuid IS NULL OR (app.id = $3 AND t.id = $4))
             ORDER BY app.name, t.name",
        )
        .bind(actor.id)
        .bind(actor.role.as_str())
        .bind(scope.map(|s| s.application_id))
        .bind(scope.map(|s| s.team_id))
        .fetch_all(&self.pool)
        .await
        .map_err(database_error)?;
        rows.into_iter()
            .map(
                |(application_id, application, team_id, team, is_manager, role)| {
                    Ok(TeamAccess {
                        application_id,
                        application,
                        team_id,
                        team,
                        is_manager,
                        access_role: stored_role(&role)?,
                    })
                },
            )
            .collect()
    }
}
