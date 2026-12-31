use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use crate::domain::session::RefreshTokenRecord;
use crate::domain::user::UserRole;

#[derive(Debug, Deserialize)]
pub struct ListUsersQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct UpdateRoleRequest {
    pub role: UserRole,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct UpdateStatusRequest {
    pub is_active: bool,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct ReplacePermissionsRequest {
    pub expected_version: Uuid,
    pub permissions: Vec<String>,
}

#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct RevokeSessionsRequest {}

/// A session as an operator sees it. The token digest is not included: an
/// operator needs to know a session exists and when it was issued, never how to
/// present it.
#[derive(Debug, Serialize)]
pub struct SessionResponse {
    pub id: Uuid,
    pub family_id: Uuid,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<String>,
    pub status: &'static str,
}

impl From<RefreshTokenRecord> for SessionResponse {
    fn from(record: RefreshTokenRecord) -> Self {
        let status = if record.is_revoked() {
            "revoked"
        } else if record.is_consumed() {
            "rotated"
        } else if record.is_expired(Utc::now()) {
            "expired"
        } else {
            "active"
        };

        Self {
            id: record.id,
            family_id: record.family_id,
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            used_at: record.used_at,
            revoked_at: record.revoked_at,
            revoked_reason: record.revoked_reason,
            status,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RoleGrantsResponse {
    pub version: Uuid,
    pub role: UserRole,
    pub permissions: Vec<String>,
}
