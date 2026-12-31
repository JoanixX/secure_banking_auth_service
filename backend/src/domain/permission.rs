use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::user::UserRole;

/// A role and its grants as reviewed at one committed revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolePolicy {
    pub role: UserRole,
    pub version: Uuid,
    pub permissions: Vec<Permission>,
}

/// The complete set of things a caller can be allowed to do. Every variant maps
/// to at least one route, so the list cannot drift into describing capabilities
/// the service does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Read your own profile.
    ProfileRead,
    /// List and inspect other users.
    UsersRead,
    /// Change another user's role or active status.
    UsersWrite,
    /// List another user's refresh-token families.
    SessionsRead,
    /// Force-revoke another user's sessions.
    SessionsRevoke,
    /// Read the role-to-permission grant table.
    RolesRead,
    /// Rewrite the role-to-permission grant table.
    RolesWrite,
}

impl Permission {
    pub fn as_str(&self) -> &'static str {
        match self {
            Permission::ProfileRead => "profile:read",
            Permission::UsersRead => "users:read",
            Permission::UsersWrite => "users:write",
            Permission::SessionsRead => "sessions:read",
            Permission::SessionsRevoke => "sessions:revoke",
            Permission::RolesRead => "roles:read",
            Permission::RolesWrite => "roles:write",
        }
    }

    pub const ALL: [Permission; 7] = [
        Permission::ProfileRead,
        Permission::UsersRead,
        Permission::UsersWrite,
        Permission::SessionsRead,
        Permission::SessionsRevoke,
        Permission::RolesRead,
        Permission::RolesWrite,
    ];
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown permission: {0}")]
pub struct ParsePermissionError(String);

impl FromStr for Permission {
    type Err = ParsePermissionError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Permission::ALL
            .into_iter()
            .find(|permission| permission.as_str() == value)
            .ok_or_else(|| ParsePermissionError(value.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions_round_trip_through_strings() {
        for permission in Permission::ALL {
            assert_eq!(
                permission.as_str().parse::<Permission>().unwrap(),
                permission
            );
        }
        assert!("users:delete".parse::<Permission>().is_err());
    }

    #[test]
    fn permission_names_are_unique() {
        let mut names: Vec<&str> = Permission::ALL.iter().map(|p| p.as_str()).collect();
        names.sort_unstable();
        let total = names.len();
        names.dedup();
        assert_eq!(names.len(), total);
    }
}
