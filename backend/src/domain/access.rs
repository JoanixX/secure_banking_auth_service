use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::user::UserRole;

/// Both identifiers must match the same team in storage.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Scope {
    pub application_id: Uuid,
    pub team_id: Uuid,
}

#[derive(Clone, Copy)]
pub struct Actor {
    pub id: Uuid,
    pub role: UserRole,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Membership {
    Member,
    Manager,
    Absent,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessRole {
    None,
    Viewer,
    Approver,
}

#[derive(Debug, Deserialize)]
pub enum Action {
    #[serde(rename = "payments:read")]
    Read,
    #[serde(rename = "payments:approve")]
    Approve,
}

impl AccessRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Viewer => "viewer",
            Self::Approver => "approver",
        }
    }

    pub fn allows(self, action: Action) -> bool {
        matches!(
            (self, action),
            (Self::Viewer, Action::Read) | (Self::Approver, Action::Read | Action::Approve)
        )
    }
}

#[derive(Serialize)]
pub struct NamedResource {
    pub id: Uuid,
    pub name: String,
}

#[derive(Serialize)]
pub struct Application {
    pub id: Uuid,
    pub name: String,
    pub teams: Vec<NamedResource>,
}

#[derive(Serialize)]
pub struct Member {
    pub user_id: Uuid,
    pub email: String,
    pub is_manager: bool,
    pub manager_id: Option<Uuid>,
    pub access_role: AccessRole,
}

#[derive(Serialize)]
pub struct TeamAccess {
    pub application_id: Uuid,
    pub application: String,
    pub team_id: Uuid,
    pub team: String,
    pub is_manager: bool,
    pub access_role: AccessRole,
}
