//! Outbound ports. The core depends on these traits; the adapters in `infra`
//! depend on the core. Nothing in this module names Postgres or Redis, which is
//! what lets the service tests run against in-memory doubles.

pub mod access;

use std::collections::HashSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::core::error::ServiceResult;
use crate::domain::access::Actor;
use crate::domain::invitation::Invitation;
use crate::domain::permission::{Permission, RolePolicy};
use crate::domain::session::{RefreshTokenRecord, RevocationReason};
use crate::domain::user::{User, UserRole};

/// Role changes, deactivation and password updates must retire all sessions
/// and advance the account revision in the same transaction.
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
    /// Read the account and exclude durable token denials in one snapshot.
    async fn find_for_session(&self, id: Uuid, jti: Uuid) -> ServiceResult<Option<User>>;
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
    async fn insert(&self, record: &RefreshTokenRecord, expected_version: i64)
        -> ServiceResult<()>;
    async fn find_by_hash(&self, token_hash: &str) -> ServiceResult<Option<RefreshTokenRecord>>;

    /// Consume `id` and store `successor` in one transaction. Returns `false`
    /// when `id` was no longer unconsumed, which is how two concurrent refreshes
    /// of the same token resolve: exactly one wins and the loser is treated as a
    /// reuse.
    async fn rotate(&self, id: Uuid, successor: &RefreshTokenRecord) -> ServiceResult<bool>;

    /// Commit one bearer denial, its audit event and any matching
    /// owner-scoped refresh family withdrawal atomically.
    async fn logout(
        &self,
        user_id: Uuid,
        jti: Uuid,
        expires_at: DateTime<Utc>,
        refresh_hash: Option<&str>,
    ) -> ServiceResult<()>;

    /// Reuse advances the account revision once per newly burned family.
    /// A normal logout affects only the presented chain.
    async fn revoke_family(
        &self,
        family_id: Uuid,
        reason: RevocationReason,
        at: DateTime<Utc>,
    ) -> ServiceResult<u64>;

    /// Retire every family and advance the revision even with no live rows.
    async fn revoke_all_for_user(
        &self,
        user_id: Uuid,
        reason: RevocationReason,
        at: DateTime<Utc>,
    ) -> ServiceResult<u64>;

    async fn list_for_user(&self, user_id: Uuid) -> ServiceResult<Vec<RefreshTokenRecord>>;
}

/// Revocation checks and post-commit propagation.
#[async_trait]
pub trait RevocationStore: Send + Sync {
    /// Cache a committed denial. A miss always requires durable validation.
    async fn cache_denial(&self, jti: Uuid, expires_at: DateTime<Utc>) -> ServiceResult<()>;
    async fn has_cached_denial(&self, jti: Uuid) -> ServiceResult<bool>;

    /// Compare the authoritative revision with the cache, repairing lost
    /// entries. A higher cached revision or an unavailable cache denies use.
    async fn check_version(&self, user_id: Uuid, version: i64) -> ServiceResult<()>;

    /// Try delivery after commit. Durable pending work survives failure.
    async fn sync_pending(&self, user_id: Uuid) -> ServiceResult<()>;
}

/// Resolves a role to its permission set. Backed by the `role_permissions`
/// table and cached, because this runs on every authorized request.
#[async_trait]
pub trait PermissionResolver: Send + Sync {
    async fn permissions_for(&self, role: UserRole) -> ServiceResult<HashSet<Permission>>;
    async fn grants(&self) -> ServiceResult<Vec<RolePolicy>>;
    /// Compare the reviewed version and replace the grants atomically.
    async fn replace_role_permissions(
        &self,
        actor: Actor,
        role: UserRole,
        expected_version: Uuid,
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
