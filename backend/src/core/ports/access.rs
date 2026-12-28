use async_trait::async_trait;
use uuid::Uuid;

use crate::core::error::ServiceResult;
use crate::domain::access::{
    AccessRole, Actor, Application, Member, Membership, NamedResource, Scope, TeamAccess,
};

/// Implementations must check the live actor and scope in the same transaction
/// as each mutation. A manager's assignment can change between requests.
#[async_trait]
pub trait AccessRepository: Send + Sync {
    async fn applications(&self, actor: Actor) -> ServiceResult<Vec<Application>>;
    async fn create_application(&self, actor: Actor, name: &str) -> ServiceResult<NamedResource>;
    async fn create_team(
        &self,
        actor: Actor,
        application: Uuid,
        name: &str,
    ) -> ServiceResult<NamedResource>;
    async fn set_membership(
        &self,
        actor: Actor,
        scope: Scope,
        users: &[Uuid],
        membership: Membership,
    ) -> ServiceResult<()>;
    async fn replace_assignments(
        &self,
        actor: Actor,
        scope: Scope,
        manager: Uuid,
        subjects: &[Uuid],
    ) -> ServiceResult<()>;
    async fn set_access(
        &self,
        actor: Actor,
        scope: Scope,
        users: &[Uuid],
        role: AccessRole,
    ) -> ServiceResult<()>;
    async fn members(&self, actor: Actor, scope: Scope) -> ServiceResult<Vec<Member>>;
    async fn my_access(&self, actor: Actor, scope: Option<Scope>)
        -> ServiceResult<Vec<TeamAccess>>;
}
