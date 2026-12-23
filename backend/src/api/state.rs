use std::sync::Arc;

use crate::config::Config;
use crate::core::ports::{PermissionResolver, RevocationStore};
use crate::core::services::access_service::AccessService;
use crate::core::services::admin_service::AdminService;
use crate::core::services::auth_service::AuthService;
use crate::infra::security::token::TokenService;

/// Handlers receive services and adapters that keep connection pools private.
#[derive(Clone)]
pub struct AppState {
    pub passkeys: Option<Arc<crate::infra::passkeys::Passkeys>>,
    pub browser: Arc<crate::infra::repo::browser::BrowserStore>,
    pub oidc: Arc<crate::infra::oidc::Provider>,
    pub incidents: Arc<dyn crate::core::ports::incidents::IncidentRepository>,
    pub access: Arc<AccessService>,
    pub auth: Arc<AuthService>,
    pub admin: Arc<AdminService>,
    pub tokens: Arc<TokenService>,
    pub revocations: Arc<dyn RevocationStore>,
    pub permissions: Arc<dyn PermissionResolver>,
    pub config: Arc<Config>,
}
