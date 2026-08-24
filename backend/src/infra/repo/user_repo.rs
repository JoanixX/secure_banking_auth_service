use std::str::FromStr;

use async_trait::async_trait;
use chrono::Utc;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::UserRepository;
use crate::domain::user::{User, UserRole};

/// Postgres adapter for [`UserRepository`].
///
/// Queries are the runtime-checked `sqlx::query` family rather than the
/// compile-time macros, so the crate builds and its unit tests run without a
/// database reachable at compile time.
pub struct PgUserRepository {
    pool: PgPool,
}

impl PgUserRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

const COLUMNS: &str = "id, email, password_hash, role, is_active, created_at, updated_at";

fn map_user(row: &PgRow) -> ServiceResult<User> {
    let role: String = row.try_get("role").map_err(to_internal)?;

    Ok(User {
        id: row.try_get("id").map_err(to_internal)?,
        email: row.try_get("email").map_err(to_internal)?,
        password_hash: row.try_get("password_hash").map_err(to_internal)?,
        role: UserRole::from_str(&role)
            .map_err(|e| ServiceError::Internal(anyhow::anyhow!("stored role is unusable: {e}")))?,
        is_active: row.try_get("is_active").map_err(to_internal)?,
        created_at: row.try_get("created_at").map_err(to_internal)?,
        updated_at: row.try_get("updated_at").map_err(to_internal)?,
    })
}

fn to_internal(error: sqlx::Error) -> ServiceError {
    ServiceError::Internal(anyhow::Error::new(error))
}

#[async_trait]
impl UserRepository for PgUserRepository {
    async fn create(&self, user: &User) -> ServiceResult<User> {
        let row = sqlx::query(&format!(
            "INSERT INTO users (id, email, password_hash, role, is_active, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING {COLUMNS}"
        ))
        .bind(user.id)
        .bind(&user.email)
        .bind(&user.password_hash)
        .bind(user.role.as_str())
        .bind(user.is_active)
        .bind(user.created_at)
        .bind(user.updated_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|error| match &error {
            // The unique index is the authority on whether an address is taken.
            // Checking first and inserting second would leave a race between the
            // two statements; letting the constraint decide closes it.
            sqlx::Error::Database(db) if db.constraint().is_some() => {
                ServiceError::EmailAlreadyRegistered
            }
            _ => to_internal(error),
        })?;

        map_user(&row)
    }

    async fn find_by_email(&self, email: &str) -> ServiceResult<Option<User>> {
        let row = sqlx::query(&format!("SELECT {COLUMNS} FROM users WHERE email = $1"))
            .bind(email)
            .fetch_optional(&self.pool)
            .await
            .map_err(to_internal)?;

        row.as_ref().map(map_user).transpose()
    }

    async fn find_by_id(&self, id: Uuid) -> ServiceResult<Option<User>> {
        let row = sqlx::query(&format!("SELECT {COLUMNS} FROM users WHERE id = $1"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(to_internal)?;

        row.as_ref().map(map_user).transpose()
    }

    async fn list(&self, limit: i64, offset: i64) -> ServiceResult<Vec<User>> {
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM users ORDER BY created_at DESC, id LIMIT $1 OFFSET $2"
        ))
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(to_internal)?;

        rows.iter().map(map_user).collect()
    }

    async fn update_role(&self, id: Uuid, role: UserRole) -> ServiceResult<User> {
        let row = sqlx::query(&format!(
            "UPDATE users SET role = $2, updated_at = $3 WHERE id = $1 RETURNING {COLUMNS}"
        ))
        .bind(id)
        .bind(role.as_str())
        .bind(Utc::now())
        .fetch_optional(&self.pool)
        .await
        .map_err(to_internal)?
        .ok_or(ServiceError::UserNotFound(id))?;

        map_user(&row)
    }

    async fn update_active(&self, id: Uuid, is_active: bool) -> ServiceResult<User> {
        let row = sqlx::query(&format!(
            "UPDATE users SET is_active = $2, updated_at = $3 WHERE id = $1 RETURNING {COLUMNS}"
        ))
        .bind(id)
        .bind(is_active)
        .bind(Utc::now())
        .fetch_optional(&self.pool)
        .await
        .map_err(to_internal)?
        .ok_or(ServiceError::UserNotFound(id))?;

        map_user(&row)
    }

    async fn update_password_hash(&self, id: Uuid, password_hash: &str) -> ServiceResult<()> {
        let result =
            sqlx::query("UPDATE users SET password_hash = $2, updated_at = $3 WHERE id = $1")
                .bind(id)
                .bind(password_hash)
                .bind(Utc::now())
                .execute(&self.pool)
                .await
                .map_err(to_internal)?;

        if result.rows_affected() == 0 {
            return Err(ServiceError::UserNotFound(id));
        }

        Ok(())
    }
}
