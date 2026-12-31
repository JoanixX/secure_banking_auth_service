use uuid::Uuid;

use crate::domain::permission::Permission;

/// Failures the core can produce. The API layer maps these onto status codes;
/// nothing here knows what HTTP is.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("email already registered")]
    EmailAlreadyRegistered,

    #[error("invitation is invalid or no longer available")]
    InvalidInvitation,

    #[error("invalid credentials")]
    InvalidCredentials,

    #[error("administrator authenticator setup required")]
    MfaSetupRequired,

    #[error("authenticator code required")]
    MfaRequired,

    #[error("too many sign-in attempts")]
    LoginThrottled(u64),

    #[error("sign-in temporarily unavailable")]
    LoginUnavailable,

    #[error("account is deactivated")]
    AccountDeactivated,

    #[error("refresh token is not valid")]
    InvalidRefreshToken,

    #[error("refresh token was already used; the session family has been revoked")]
    RefreshTokenReuseDetected,

    #[error("access token has been revoked")]
    TokenRevoked,

    #[error("access denied for this operation")]
    AccessDenied,

    #[error("missing permission: {0}")]
    PermissionDenied(Permission),

    #[error("role policy changed. Review current grants before retrying")]
    PolicyConflict,

    #[error("user {0} not found")]
    UserNotFound(Uuid),

    #[error("{0}")]
    Validation(String),

    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

pub type ServiceResult<T> = Result<T, ServiceError>;
