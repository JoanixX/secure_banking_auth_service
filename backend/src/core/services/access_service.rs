use std::collections::HashSet;
use std::sync::Arc;

use tracing::info;
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::access::AccessRepository;
use crate::domain::access::{
    AccessRole, Action, Actor, Application, Member, Membership, NamedResource, Scope, TeamAccess,
};
use crate::domain::user::UserRole;

pub struct AccessService {
    repo: Arc<dyn AccessRepository>,
}

fn require_super_admin(actor: Actor) -> ServiceResult<()> {
    if actor.role != UserRole::SuperAdmin {
        return Err(ServiceError::AccessDenied);
    }
    Ok(())
}

fn validate_targets(actor: Actor, users: &[Uuid]) -> ServiceResult<()> {
    if users.contains(&actor.id) {
        return Err(ServiceError::AccessDenied);
    }
    if users.is_empty()
        || users.len() > 100
        || users.iter().collect::<HashSet<_>>().len() != users.len()
    {
        return Err(ServiceError::Validation(
            "select 1 to 100 distinct accounts".into(),
        ));
    }
    Ok(())
}

fn resource_name(name: &str) -> ServiceResult<&str> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 100 || trimmed.chars().any(char::is_control)
    {
        return Err(ServiceError::Validation(
            "name must contain 1 to 100 printable characters".into(),
        ));
    }
    Ok(trimmed)
}

impl AccessService {
    pub fn new(repo: Arc<dyn AccessRepository>) -> Self {
        Self { repo }
    }

    pub async fn applications(&self, actor: Actor) -> ServiceResult<Vec<Application>> {
        require_super_admin(actor)?;
        self.repo.applications(actor).await
    }

    pub async fn create_application(
        &self,
        actor: Actor,
        name: &str,
    ) -> ServiceResult<NamedResource> {
        require_super_admin(actor)?;
        let app = self
            .repo
            .create_application(actor, resource_name(name)?)
            .await?;
        info!(actor_id = %actor.id, application_id = %app.id, "application created");
        Ok(app)
    }

    pub async fn create_team(
        &self,
        actor: Actor,
        application: Uuid,
        name: &str,
    ) -> ServiceResult<NamedResource> {
        require_super_admin(actor)?;
        let team = self
            .repo
            .create_team(actor, application, resource_name(name)?)
            .await?;
        info!(actor_id = %actor.id, %application, team_id = %team.id, "team created");
        Ok(team)
    }

    pub async fn set_membership(
        &self,
        actor: Actor,
        scope: Scope,
        users: &[Uuid],
        membership: Membership,
    ) -> ServiceResult<()> {
        require_super_admin(actor)?;
        validate_targets(actor, users)?;
        self.repo
            .set_membership(actor, scope, users, membership)
            .await?;
        info!(actor_id = %actor.id, ?scope, count = users.len(), ?membership, "team membership updated");
        Ok(())
    }

    pub async fn replace_assignments(
        &self,
        actor: Actor,
        scope: Scope,
        manager: Uuid,
        subjects: &[Uuid],
    ) -> ServiceResult<()> {
        require_super_admin(actor)?;
        if subjects.len() > 100
            || subjects.contains(&manager)
            || subjects.iter().collect::<HashSet<_>>().len() != subjects.len()
        {
            return Err(ServiceError::Validation(
                "select up to 100 distinct members other than the manager".into(),
            ));
        }
        self.repo
            .replace_assignments(actor, scope, manager, subjects)
            .await?;
        info!(actor_id = %actor.id, ?scope, %manager, count = subjects.len(), "assignments replaced");
        Ok(())
    }

    pub async fn set_access(
        &self,
        actor: Actor,
        scope: Scope,
        users: &[Uuid],
        role: AccessRole,
    ) -> ServiceResult<()> {
        if actor.role != UserRole::User {
            return Err(ServiceError::AccessDenied);
        }
        validate_targets(actor, users)?;
        self.repo.set_access(actor, scope, users, role).await?;
        info!(actor_id = %actor.id, ?scope, count = users.len(), ?role, "application access updated");
        Ok(())
    }

    pub async fn members(&self, actor: Actor, scope: Scope) -> ServiceResult<Vec<Member>> {
        self.repo.members(actor, scope).await
    }

    pub async fn my_access(&self, actor: Actor) -> ServiceResult<Vec<TeamAccess>> {
        self.repo.my_access(actor, None).await
    }

    pub async fn check(&self, actor: Actor, scope: Scope, action: Action) -> ServiceResult<()> {
        let access = self.repo.my_access(actor, Some(scope)).await?;
        if !access
            .first()
            .is_some_and(|entry| entry.access_role.allows(action))
        {
            return Err(ServiceError::AccessDenied);
        }
        Ok(())
    }
}
