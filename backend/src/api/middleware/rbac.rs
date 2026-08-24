//! Authorization: decide whether an already-identified caller may proceed.

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::api::error::ApiError;
use crate::api::extract::AuthenticatedUser;
use crate::api::state::AppState;
use crate::core::error::ServiceError;
use crate::domain::permission::Permission;

/// The state a permission check needs: the application, plus the one permission
/// this particular route demands.
#[derive(Clone)]
pub struct RequiredPermission {
    pub state: AppState,
    pub permission: Permission,
}

impl RequiredPermission {
    pub fn new(state: AppState, permission: Permission) -> Self {
        Self { state, permission }
    }
}

/// Reject the request unless the caller's role grants `permission`.
///
/// The permission is bound per route rather than looked up from a table of
/// paths, so a new endpoint cannot be added without stating what it requires:
/// an unguarded route is a visible omission in the router itself, not a missing
/// row somewhere else.
pub async fn require_permission(
    State(required): State<RequiredPermission>,
    request: Request,
    next: Next,
) -> Response {
    // Cloned out before the await for the same reason as in `authenticate`:
    // a borrow of the request held across one would make this future non-`Send`.
    let caller = request.extensions().get::<AuthenticatedUser>().cloned();

    match check(&required, caller).await {
        Ok(()) => next.run(request).await,
        Err(error) => error.into_response(),
    }
}

async fn check(
    required: &RequiredPermission,
    caller: Option<AuthenticatedUser>,
) -> Result<(), ApiError> {
    // Authentication runs as an outer layer, so by the time this executes the
    // caller is already known. Its absence means the route was assembled wrong,
    // and the request is refused rather than allowed through unidentified.
    let caller = caller.ok_or_else(|| {
        ApiError::Unauthenticated("permission check ran before authentication".into())
    })?;

    // The role travels in the token; what that role may do is resolved now, so
    // an operator who edits a grant does not have to wait for tokens to expire.
    let granted = required
        .state
        .permissions
        .permissions_for(caller.role)
        .await?;

    if !granted.contains(&required.permission) {
        return Err(ServiceError::PermissionDenied(required.permission).into());
    }

    Ok(())
}

/// Attach a permission requirement to the route it precedes.
///
/// `route_layer` is deliberate: unlike `layer`, it does not run for requests
/// that matched no route, so a wrong path still answers 404 instead of 401.
#[macro_export]
macro_rules! guard {
    ($state:expr, $permission:expr) => {
        axum::middleware::from_fn_with_state::<
            _,
            _,
            (
                axum::extract::State<$crate::api::middleware::rbac::RequiredPermission>,
                axum::extract::Request,
            ),
        >(
            $crate::api::middleware::rbac::RequiredPermission::new($state.clone(), $permission),
            $crate::api::middleware::rbac::require_permission,
        )
    };
}
