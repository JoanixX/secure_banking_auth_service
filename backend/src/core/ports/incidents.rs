use async_trait::async_trait;
use uuid::Uuid;

use crate::core::error::ServiceResult;
use crate::domain::incident::{Decision, Incident};
use crate::domain::user::User;

#[async_trait]
pub trait IncidentRepository: Send + Sync {
    async fn report(
        &self,
        actor: &User,
        team: Uuid,
        subject: Uuid,
        evidence: Uuid,
    ) -> ServiceResult<Uuid>;
    async fn view(&self, actor: Uuid, id: Uuid) -> ServiceResult<Incident>;
    async fn decide(
        &self,
        actor: &User,
        id: Uuid,
        action: Decision,
        review: Option<Uuid>,
    ) -> ServiceResult<Option<String>>;
    async fn recover(&self, code: &str, new_password: String) -> ServiceResult<()>;
}
