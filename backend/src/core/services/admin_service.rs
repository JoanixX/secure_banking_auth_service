//! Administrative operations. Every method here is reachable only through a
//! route guarded by a permission, and the ones that change what a user may do
//! also end that user's sessions, so a downgrade takes effect at once instead
//! of at the next access-token expiry.

use std::sync::Arc;

use tracing::info;
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::{PermissionResolver, RefreshTokenRepository, UserRepository};
use crate::core::services::auth_service::AuthService;
use crate::domain::access::Actor;
use crate::domain::permission::Permission;
use crate::domain::session::{RefreshTokenRecord, RevocationReason};
use crate::domain::user::{User, UserRole};

pub struct AdminService {
    users: Arc<dyn UserRepository>,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    permissions: Arc<dyn PermissionResolver>,
    auth: Arc<AuthService>,
}

impl AdminService {
    pub fn new(
        users: Arc<dyn UserRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        permissions: Arc<dyn PermissionResolver>,
        auth: Arc<AuthService>,
    ) -> Self {
        Self {
            users,
            refresh_tokens,
            permissions,
            auth,
        }
    }

    pub async fn list_users(&self, limit: i64, offset: i64) -> ServiceResult<Vec<User>> {
        let limit = limit.clamp(1, 100);
        let offset = offset.max(0);
        self.users.list(limit, offset).await
    }

    pub async fn get_user(&self, id: Uuid) -> ServiceResult<User> {
        self.users
            .find_by_id(id)
            .await?
            .ok_or(ServiceError::UserNotFound(id))
    }

    // Include the checked target role in the write so a concurrent promotion
    // cannot be overwritten under the authority of an earlier decision.
    async fn editable_role(
        &self,
        actor: Actor,
        target_id: Uuid,
        new_role: Option<UserRole>,
    ) -> ServiceResult<UserRole> {
        let target = self.get_user(target_id).await?;
        if new_role == Some(UserRole::SuperAdmin) || target.role == UserRole::SuperAdmin {
            return Err(ServiceError::AccessDenied);
        }
        let current = self.get_user(actor.id).await?;
        if !current.is_active || current.role != actor.role {
            return Err(ServiceError::AccessDenied);
        }
        if (new_role == Some(UserRole::Admin) || target.role == UserRole::Admin)
            && current.role != UserRole::SuperAdmin
        {
            return Err(ServiceError::AccessDenied);
        }
        Ok(target.role)
    }

    /// Move a user to a different role and retire their live tokens.
    ///
    /// Roles are copied into access-token claims, so an unrevoked token minted
    /// before this call would keep asserting the old role until it expired.
    /// That is exactly the window an operator is trying to close when they
    /// demote someone, so the sessions go with the change.
    pub async fn set_role(
        &self,
        actor: Actor,
        target_id: Uuid,
        role: UserRole,
    ) -> ServiceResult<User> {
        if actor.id == target_id {
            // Self-service role changes are refused so that an operator cannot
            // strand themselves outside the permission they need to undo it.
            return Err(ServiceError::Validation(
                "an administrator cannot change their own role".into(),
            ));
        }

        let expected = self.editable_role(actor, target_id, Some(role)).await?;
        let updated = self.users.update_role(target_id, expected, role).await?;
        self.auth
            .logout_all(target_id, RevocationReason::RoleChanged)
            .await?;

        info!(actor_id = %actor.id, %target_id, new_role = role.as_str(), "role changed");
        Ok(updated)
    }

    /// Activate or deactivate an account. Deactivation revokes sessions, since
    /// a disabled account that keeps a working token is not disabled.
    pub async fn set_active(
        &self,
        actor: Actor,
        target_id: Uuid,
        is_active: bool,
    ) -> ServiceResult<User> {
        if actor.id == target_id && !is_active {
            return Err(ServiceError::Validation(
                "an administrator cannot deactivate their own account".into(),
            ));
        }

        let expected = self.editable_role(actor, target_id, None).await?;
        let updated = self
            .users
            .update_active(target_id, expected, is_active)
            .await?;

        if !is_active {
            self.auth
                .logout_all(target_id, RevocationReason::AccountDeactivated)
                .await?;
        }

        info!(actor_id = %actor.id, %target_id, is_active, "account status changed");
        Ok(updated)
    }

    pub async fn list_sessions(&self, user_id: Uuid) -> ServiceResult<Vec<RefreshTokenRecord>> {
        self.get_user(user_id).await?;
        self.refresh_tokens.list_for_user(user_id).await
    }

    pub async fn revoke_sessions(&self, actor_id: Uuid, target_id: Uuid) -> ServiceResult<()> {
        if self.get_user(target_id).await?.role == UserRole::SuperAdmin {
            return Err(ServiceError::AccessDenied);
        }
        self.auth
            .logout_all(target_id, RevocationReason::AdminRevoked)
            .await?;

        info!(%actor_id, %target_id, "sessions revoked by administrator");
        Ok(())
    }

    pub async fn grants(&self) -> ServiceResult<Vec<(UserRole, Permission)>> {
        self.permissions.grants().await
    }

    /// Replace the permissions granted to a role.
    pub async fn set_role_permissions(
        &self,
        actor_id: Uuid,
        role: UserRole,
        permissions: &[Permission],
    ) -> ServiceResult<()> {
        if role == UserRole::SuperAdmin {
            return Err(ServiceError::AccessDenied);
        }
        if role == UserRole::Admin && !permissions.contains(&Permission::RolesWrite) {
            return Err(ServiceError::Validation(
                "the admin role must keep roles:write, otherwise no one can edit grants again"
                    .into(),
            ));
        }

        self.permissions
            .replace_role_permissions(role, permissions)
            .await?;

        info!(
            %actor_id,
            role = role.as_str(),
            granted = permissions.len(),
            "role permissions replaced"
        );
        Ok(())
    }
}
