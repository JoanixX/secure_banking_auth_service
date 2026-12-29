use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A user as the domain sees it, independent of how it is stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    /// Argon2id PHC string. Marked `skip_serializing` so the hash cannot leak
    /// through a JSON response even if a handler returns the whole entity by
    /// mistake. This is a type-level guarantee rather than a review habit.
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: UserRole,
    pub is_active: bool,
    #[serde(default, skip_serializing)]
    pub security_epoch: i64,
    #[serde(default, skip_serializing)]
    pub token_version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl User {
    pub fn new(email: String, password_hash: String, role: UserRole) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            email: normalize_email(&email),
            password_hash,
            role,
            is_active: true,
            security_epoch: 0,
            token_version: 0,
            created_at: now,
            updated_at: now,
        }
    }
}

/// Addresses are compared case-insensitively, so they are stored folded. Doing
/// it here rather than at the call sites keeps `user@bank.example` and
/// `User@Bank.example` from becoming two accounts.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserRole {
    #[serde(rename = "super_admin")]
    SuperAdmin,
    Admin,
    Moderator,
    User,
}

impl UserRole {
    pub fn requires_mfa(self) -> bool {
        matches!(self, Self::Admin | Self::SuperAdmin)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            UserRole::SuperAdmin => "super_admin",
            UserRole::Admin => "admin",
            UserRole::Moderator => "moderator",
            UserRole::User => "user",
        }
    }

    pub const ALL: [UserRole; 4] = [
        UserRole::SuperAdmin,
        UserRole::Admin,
        UserRole::Moderator,
        UserRole::User,
    ];
}

impl fmt::Display for UserRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown role: {0}")]
pub struct ParseRoleError(String);

impl FromStr for UserRole {
    type Err = ParseRoleError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "super_admin" => Ok(UserRole::SuperAdmin),
            "admin" => Ok(UserRole::Admin),
            "moderator" => Ok(UserRole::Moderator),
            "user" => Ok(UserRole::User),
            other => Err(ParseRoleError(other.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_is_folded_and_trimmed() {
        let user = User::new(
            "  Casey@Bank.Example  ".into(),
            "hash".into(),
            UserRole::User,
        );
        assert_eq!(user.email, "casey@bank.example");
    }

    #[test]
    fn password_hash_never_serializes() {
        let user = User::new(
            "casey@bank.example".into(),
            "secret-hash".into(),
            UserRole::User,
        );
        let json = serde_json::to_string(&user).expect("user serializes");
        assert!(!json.contains("secret-hash"));
        assert!(!json.contains("password_hash"));
    }

    #[test]
    fn roles_round_trip_through_strings() {
        for role in UserRole::ALL {
            assert_eq!(role.as_str().parse::<UserRole>().unwrap(), role);
        }
        assert!("root".parse::<UserRole>().is_err());
    }
}
