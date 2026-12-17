use std::sync::Arc;

use crate::config::Config;
use crate::core::ports::{PermissionResolver, RevocationStore};
use crate::core::services::access_service::AccessService;
use crate::core::services::admin_service::AdminService;
use crate::core::services::auth_service::AuthService;
use crate::infra::security::token::TokenService;

/// Everything a handler is allowed to reach. Handlers get services, never
/// pools: the only way to touch the database is through a port.
#[derive(Clone)]
pub struct AppState {
    pub incidents: Arc<dyn crate::core::ports::incidents::IncidentRepository>,
    pub access: Arc<AccessService>,
    pub auth: Arc<AuthService>,
    pub admin: Arc<AdminService>,
    pub tokens: Arc<TokenService>,
    pub revocations: Arc<dyn RevocationStore>,
    pub permissions: Arc<dyn PermissionResolver>,
    pub config: Arc<Config>,
}
