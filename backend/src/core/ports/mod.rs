//! Outbound ports. The core depends on these traits; the adapters in `infra`
//! depend on the core. Nothing in this module names Postgres or Redis, which is
//! what lets the service tests run against in-memory doubles.

pub mod access;

use std::collections::HashSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::core::error::ServiceResult;
use crate::domain::invitation::Invitation;
use crate::domain::permission::Permission;
use crate::domain::session::{RefreshTokenRecord, RevocationReason};
use crate::domain::user::{User, UserRole};

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn create(&self, user: &User) -> ServiceResult<User>;
    async fn issue_invitation(&self, invitation: &Invitation) -> ServiceResult<()>;
    async fn revoke_invitation(&self, id: Uuid, actor: Uuid) -> ServiceResult<()>;
    /// Cheap preflight before hashing. The final transaction repeats all checks.
    async fn check_invitation(&self, email: &str, token_hash: &str) -> ServiceResult<()>;
    /// Consume the invitation and create the account as one atomic write.
    async fn create_invited(&self, user: &User, token_hash: &str) -> ServiceResult<User>;
    async fn find_by_email(&self, email: &str) -> ServiceResult<Option<User>>;
    async fn find_by_id(&self, id: Uuid) -> ServiceResult<Option<User>>;
    async fn list(&self, limit: i64, offset: i64) -> ServiceResult<Vec<User>>;
    async fn update_role(
        &self,
        id: Uuid,
        expected: UserRole,
        role: UserRole,
    ) -> ServiceResult<User>;
    async fn update_active(
        &self,
        id: Uuid,
        expected: UserRole,
        is_active: bool,
    ) -> ServiceResult<User>;
    async fn update_password_hash(
        &self,
        id: Uuid,
        password_hash: &str,
        expected_epoch: i64,
    ) -> ServiceResult<()>;
}

#[async_trait]
pub trait RefreshTokenRepository: Send + Sync {
    async fn insert(&self, record: &RefreshTokenRecord) -> ServiceResult<()>;
    async fn find_by_hash(&self, token_hash: &str) -> ServiceResult<Option<RefreshTokenRecord>>;

    /// Consume `id` and store `successor` in one transaction. Returns `false`
    /// when `id` was no longer unconsumed, which is how two concurrent refreshes
    /// of the same token resolve: exactly one wins and the loser is treated as a
    /// reuse.
    async fn rotate(&self, id: Uuid, successor: &RefreshTokenRecord) -> ServiceResult<bool>;

    /// Revoke every live token in one rotation chain. Returns how many rows changed.
    async fn revoke_family(
        &self,
        family_id: Uuid,
        reason: RevocationReason,
        at: DateTime<Utc>,
    ) -> ServiceResult<u64>;

    /// Revoke every live token belonging to a user, across all families.
    async fn revoke_all_for_user(
        &self,
        user_id: Uuid,
        reason: RevocationReason,
        at: DateTime<Utc>,
    ) -> ServiceResult<u64>;

    async fn list_for_user(&self, user_id: Uuid) -> ServiceResult<Vec<RefreshTokenRecord>>;
}

/// Hot-path revocation state. Every authenticated request consults this, so the
/// implementation is expected to answer from memory rather than from a table.
#[async_trait]
pub trait RevocationStore: Send + Sync {
    /// Deny a single access token until `expires_at`, after which the token is
    /// worthless anyway and the entry can disappear on its own.
    async fn revoke_jti(&self, jti: &str, expires_at: DateTime<Utc>) -> ServiceResult<()>;

    async fn is_jti_revoked(&self, jti: &str) -> ServiceResult<bool>;

    /// The user's current token version. Absent state reads as zero, which is
    /// the version stamped into tokens before anything has been revoked.
    async fn token_version(&self, user_id: Uuid) -> ServiceResult<u64>;

    /// Increment the user's token version, invalidating every access token that
    /// carries a lower one, and return the new value.
    ///
    /// A counter rather than a timestamp is deliberate. A "reject anything
    /// issued before now" marker has to compare against `iat`, which has
    /// one-second resolution, so a token minted in the same second as the
    /// revocation lands on the wrong side of the boundary depending on timing.
    /// A counter has no such ambiguity: a token is either from before the
    /// increment or after it.
    ///
    /// `retain_for` bounds how long the counter is kept. It is safe to forget
    /// afterwards because every token stamped with an older version has expired
    /// by then.
    async fn bump_token_version(
        &self,
        user_id: Uuid,
        retain_for: chrono::Duration,
    ) -> ServiceResult<u64>;
}

/// Resolves a role to its permission set. Backed by the `role_permissions`
/// table and cached, because this runs on every authorized request.
#[async_trait]
pub trait PermissionResolver: Send + Sync {
    async fn permissions_for(&self, role: UserRole) -> ServiceResult<HashSet<Permission>>;
    async fn grants(&self) -> ServiceResult<Vec<(UserRole, Permission)>>;
    async fn replace_role_permissions(
        &self,
        role: UserRole,
        permissions: &[Permission],
    ) -> ServiceResult<()>;
}

#[async_trait]
pub trait LoginProtection: Send + Sync {
    /// Reserve capacity before account lookup and password verification.
    async fn admit(&self, email: &str, peer: std::net::IpAddr) -> ServiceResult<()>;
    /// Consume exactly one time step, including on the first sign-in.
    async fn verify_totp(&self, id: Uuid, code: &str) -> ServiceResult<()>;
}
pub mod incidents;
