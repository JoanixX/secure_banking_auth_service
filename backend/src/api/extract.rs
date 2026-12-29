use std::net::{Ipv4Addr, SocketAddr};

use async_trait::async_trait;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use axum::Json;
use serde::{de::DeserializeOwned, Deserialize};
use uuid::Uuid;
use validator::Validate;

use crate::api::error::{ApiError, ApiResult};
use crate::api::state::AppState;
use crate::core::error::ServiceError;
use crate::domain::user::UserRole;
use crate::infra::security::token::Claims;

/// A JSON body that has been through its `validator` rules.
///
/// Deriving `Validate` on a DTO does nothing on its own; something has to call
/// it. Routing every body through this extractor is what turns those
/// annotations into enforcement instead of documentation.
pub struct ValidatedJson<T>(pub T);

#[async_trait]
impl<T, S> FromRequest<S> for ValidatedJson<T>
where
    T: DeserializeOwned + Validate,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(request, state)
            .await
            .map_err(|rejection| ApiError::BadRequest(rejection.body_text()))?;

        value.validate().map_err(|errors| {
            ApiError::from(crate::core::error::ServiceError::Validation(describe(
                &errors,
            )))
        })?;

        Ok(ValidatedJson(value))
    }
}

fn describe(errors: &validator::ValidationErrors) -> String {
    let mut parts: Vec<String> = errors
        .field_errors()
        .iter()
        .flat_map(|(field, failures)| {
            failures.iter().map(move |failure| {
                let detail = failure
                    .message
                    .as_ref()
                    .map(|message| message.to_string())
                    .unwrap_or_else(|| failure.code.to_string());
                format!("{field}: {detail}")
            })
        })
        .collect();

    parts.sort();
    parts.join("; ")
}

/// A path parameter, rejected through the API's own error shape.
///
/// Axum's `Path` answers a malformed segment with a plain-text body, which
/// would be the one response in the service that does not match the documented
/// envelope. Wrapping it keeps the contract uniform.
pub struct ApiPath<T>(pub T);

#[async_trait]
impl<T, S> FromRequestParts<S> for ApiPath<T>
where
    T: serde::de::DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(value)| ApiPath(value))
            .map_err(|rejection: PathRejection| ApiError::BadRequest(rejection.body_text()))
    }
}

/// A query string, rejected through the API's own error shape.
pub struct ApiQuery<T>(pub T);

#[async_trait]
impl<T, S> FromRequestParts<S> for ApiQuery<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(value)| ApiQuery(value))
            .map_err(|rejection: QueryRejection| ApiError::BadRequest(rejection.body_text()))
    }
}

/// The caller, as established by the authentication middleware.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: Uuid,
    pub role: UserRole,
    pub claims: Claims,
}

#[async_trait]
impl<S> FromRequestParts<S> for AuthenticatedUser
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // Nothing but the middleware inserts this extension, so a handler that
        // asks for it on an unguarded route fails closed rather than running
        // without a caller.
        parts
            .extensions
            .get::<AuthenticatedUser>()
            .cloned()
            .ok_or_else(|| {
                ApiError::Unauthenticated("this route requires an authenticated caller".into())
            })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    password: String,
    totp: Option<String>,
}

#[derive(Deserialize)]
struct Write<T> {
    proof: Proof,
    #[serde(flatten)]
    change: T,
}

/// A new proof is required in the same request as each write. No time-based
/// elevation or reusable grant is attached to the bearer token.
pub(crate) struct Confirmed<T>(pub AuthenticatedUser, pub T);

#[async_trait]
impl<T: DeserializeOwned + Validate + Send> FromRequest<AppState> for Confirmed<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &AppState) -> ApiResult<Self> {
        let caller = req
            .extensions()
            .get::<AuthenticatedUser>()
            .cloned()
            .ok_or(ServiceError::AccessDenied)?;
        let peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|p| p.0.ip())
            .unwrap_or(Ipv4Addr::UNSPECIFIED.into());
        // Do not reflect rejected JSON values containing operator secrets.
        let Json(Write { proof, change }) = Json::<Write<T>>::from_request(req, state)
            .await
            .map_err(|_| {
                ApiError::BadRequest("Expected a change and fresh operator proof".into())
            })?;
        change
            .validate()
            .map_err(|_| ServiceError::Validation("invalid change".into()))?;
        let user = state
            .auth
            .step_up(caller.user_id, &proof.password, proof.totp.as_deref(), peer)
            .await?;
        if user.role != caller.role
            || user.security_epoch != caller.claims.security_epoch
            || user.token_version != caller.claims.ver
        {
            return Err(ServiceError::TokenRevoked.into());
        }
        Ok(Self(caller, change))
    }
}
