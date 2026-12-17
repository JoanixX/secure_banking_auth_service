use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

/// One issued refresh token. The raw value never appears here — only its
/// digest — so this record is safe to log, list over the API, and dump.
#[derive(Debug, Clone, Serialize)]
pub struct RefreshTokenRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    /// Rotation chain this token belongs to. One login opens one family.
    pub family_id: Uuid,
    #[serde(skip_serializing)]
    pub mfa_verified: bool,
    #[serde(skip_serializing)]
    pub security_epoch: i64,
    #[serde(skip_serializing)]
    pub token_hash: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Set the moment the token is exchanged. A second exchange of the same
    /// row is a reuse, not a retry.
    pub used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<String>,
    pub replaced_by: Option<Uuid>,
}

impl RefreshTokenRecord {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at <= now
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    pub fn is_consumed(&self) -> bool {
        self.used_at.is_some()
    }

    /// A token is exchangeable exactly once, before it expires, and only while
    /// its family is intact.
    pub fn is_usable(&self, now: DateTime<Utc>) -> bool {
        !self.is_revoked() && !self.is_consumed() && !self.is_expired(now)
    }
}

/// Why a family stopped being valid. Carried into the database so an operator
/// can tell a normal logout apart from a detected theft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationReason {
    Logout,
    LogoutAll,
    ReuseDetected,
    PasswordChanged,
    RoleChanged,
    AccountDeactivated,
    AdminRevoked,
}

impl RevocationReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            RevocationReason::Logout => "logout",
            RevocationReason::LogoutAll => "logout_all",
            RevocationReason::ReuseDetected => "reuse_detected",
            RevocationReason::PasswordChanged => "password_changed",
            RevocationReason::RoleChanged => "role_changed",
            RevocationReason::AccountDeactivated => "account_deactivated",
            RevocationReason::AdminRevoked => "admin_revoked",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn record(now: DateTime<Utc>) -> RefreshTokenRecord {
        RefreshTokenRecord {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            family_id: Uuid::new_v4(),
            mfa_verified: false,
            security_epoch: 0,
            token_hash: "digest".into(),
            issued_at: now,
            expires_at: now + Duration::days(7),
            used_at: None,
            revoked_at: None,
            revoked_reason: None,
            replaced_by: None,
        }
    }

    #[test]
    fn a_fresh_token_is_usable() {
        let now = Utc::now();
        assert!(record(now).is_usable(now));
    }

    #[test]
    fn consumed_revoked_and_expired_tokens_are_not_usable() {
        let now = Utc::now();

        let mut consumed = record(now);
        consumed.used_at = Some(now);
        assert!(!consumed.is_usable(now));

        let mut revoked = record(now);
        revoked.revoked_at = Some(now);
        assert!(!revoked.is_usable(now));

        let expired = record(now - Duration::days(8));
        assert!(!expired.is_usable(now));
    }
}
