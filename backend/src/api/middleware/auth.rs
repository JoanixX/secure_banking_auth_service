//! Authentication: turn a bearer token into a caller, or reject the request.

use axum::extract::{Request, State};
use axum::http::header;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::api::error::ApiError;
use crate::api::extract::AuthenticatedUser;
use crate::api::state::AppState;
use crate::core::error::ServiceError;

/// Verify the access token and attach the caller to the request.
///
/// Verification happens in two stages, and both are necessary. The signature
/// check proves the token was minted by this service, for this audience, and
/// has not expired. The revocation check proves it has not been withdrawn
/// since — which the token can never tell you itself, because a JWT is a
/// statement about the past that its holder cannot be made to forget.
pub async fn authenticate(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    // The header is copied out before any await. Holding a borrow of the
    // request across one would make this future non-`Send`, which the router
    // requires.
    let credentials = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);

    match authorize(&state, credentials).await {
        Ok(caller) => {
            request.extensions_mut().insert(caller);
            next.run(request).await
        }
        Err(error) => error.into_response(),
    }
}

async fn authorize(
    state: &AppState,
    credentials: Option<String>,
) -> Result<AuthenticatedUser, ApiError> {
    let credentials = credentials
        .ok_or_else(|| ApiError::Unauthenticated("missing Authorization header".into()))?;

    // The scheme is compared case-insensitively because RFC 7235 defines it
    // that way and clients do send `bearer`.
    let token = credentials
        .split_once(' ')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
        .map(|(_, token)| token.trim())
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            ApiError::Unauthenticated("Authorization header must be 'Bearer <token>'".into())
        })?;

    let claims = state
        .tokens
        .verify_access_token(token)
        .map_err(|error| ApiError::Unauthenticated(error.to_string()))?;

    let user_id = claims
        .user_id()
        .map_err(|error| ApiError::Unauthenticated(error.to_string()))?;

    if claims.role.requires_mfa() && !claims.mfa_verified {
        return Err(ServiceError::TokenRevoked.into());
    }

    if state.revocations.is_jti_revoked(&claims.jti).await? {
        return Err(ServiceError::TokenRevoked.into());
    }

    // One counter retires an unbounded number of tokens, which is how a
    // password change, a role change, a deactivation or a detected theft takes
    // effect before the access-token lifetime runs out.
    if claims.ver < state.revocations.token_version(user_id).await? {
        return Err(ServiceError::TokenRevoked.into());
    }

    // A Redis restart must never clear an incident suspension.
    state.auth.check_session(user_id, &claims).await?;
    Ok(AuthenticatedUser {
        user_id,
        role: claims.role,
        claims,
    })
}
