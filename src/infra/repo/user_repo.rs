use crate::domain::user::User;
use axum::async_trait;
use uuid::Uuid;
use anyhow::Result;

// definimos el contrato del repositorio.
// esto permite mockear la base de datos para tests unitarios.

#[async_trait]
pub trait UserRepository {
    async fn find_by_email(&self, email: &str) -> Result<Option<User>>;
    async fn create(&self, user: User) -> Result<User>;
    async fn find_by_id(&self, id: Uuid) -> Result<Option<User>>;
}
