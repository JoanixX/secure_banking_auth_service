use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use tracing::error;

use crate::core::error::ServiceError;

/// The single error shape the API returns.
///
/// `error` is a stable machine-readable code that clients may branch on;
/// `message` is for a human reading a log or a response body and carries no
/// promise of stability.
#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub error: &'static str,
    pub message: String,
}

#[derive(Debug)]
pub enum ApiError {
    /// No usable `Authorization` header was presented.
    Unauthenticated(String),
    /// The request body could not be parsed into the expected shape.
    BadRequest(String),
    Service(ServiceError),
}

impl From<ServiceError> for ApiError {
    fn from(error: ServiceError) -> Self {
        ApiError::Service(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut retry_after = None;
        let (status, code, message) = match self {
            ApiError::Unauthenticated(message) => {
                (StatusCode::UNAUTHORIZED, "unauthenticated", message)
            }
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, "bad_request", message),
            ApiError::Service(error) => match error {
                ServiceError::EmailAlreadyRegistered => (
                    StatusCode::CONFLICT,
                    "email_already_registered",
                    error.to_string(),
                ),
                ServiceError::InvalidInvitation => (
                    StatusCode::BAD_REQUEST,
                    "invalid_invitation",
                    error.to_string(),
                ),
                ServiceError::InvalidCredentials => (
                    StatusCode::UNAUTHORIZED,
                    "invalid_credentials",
                    error.to_string(),
                ),
                ServiceError::MfaSetupRequired => (
                    StatusCode::UNAUTHORIZED,
                    "mfa_setup_required",
                    error.to_string(),
                ),
                ServiceError::MfaRequired => {
                    (StatusCode::UNAUTHORIZED, "mfa_required", error.to_string())
                }
                ServiceError::LoginThrottled(seconds) => {
                    retry_after = Some(seconds);
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        "login_throttled",
                        error.to_string(),
                    )
                }
                ServiceError::LoginUnavailable => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "login_unavailable",
                    error.to_string(),
                ),
                ServiceError::AccountDeactivated => (
                    StatusCode::FORBIDDEN,
                    "account_deactivated",
                    error.to_string(),
                ),
                ServiceError::InvalidRefreshToken => (
                    StatusCode::UNAUTHORIZED,
                    "invalid_refresh_token",
                    error.to_string(),
                ),
                ServiceError::RefreshTokenReuseDetected => (
                    StatusCode::UNAUTHORIZED,
                    "refresh_token_reuse_detected",
                    error.to_string(),
                ),
                ServiceError::TokenRevoked => {
                    (StatusCode::UNAUTHORIZED, "token_revoked", error.to_string())
                }
                ServiceError::AccessDenied => (
                    StatusCode::FORBIDDEN,
                    "permission_denied",
                    error.to_string(),
                ),
                ServiceError::PermissionDenied(_) => (
                    StatusCode::FORBIDDEN,
                    "permission_denied",
                    error.to_string(),
                ),
                ServiceError::PolicyConflict => {
                    (StatusCode::CONFLICT, "policy_conflict", error.to_string())
                }
                ServiceError::UserNotFound(_) => {
                    (StatusCode::NOT_FOUND, "user_not_found", error.to_string())
                }
                ServiceError::Validation(_) => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "validation_failed",
                    error.to_string(),
                ),
                ServiceError::Internal(cause) => {
                    // The cause is logged, never returned: a stack of database
                    // detail in a response body is free reconnaissance.
                    error!(error = ?cause, "unhandled internal error");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "an internal error occurred".to_string(),
                    )
                }
            },
        };

        let mut response = (
            status,
            Json(ErrorBody {
                error: code,
                message,
            }),
        )
            .into_response();
        if let Some(seconds) = retry_after {
            response
                .headers_mut()
                .insert(axum::http::header::RETRY_AFTER, seconds.into());
        }
        response
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
