//! Service grants are independent of user roles, payment and identity scopes.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const ACCESS_REPORT: &str = "reports:access";
pub const INCIDENT_REPORT: &str = "reports:incidents";
pub const SCOPES: [&str; 2] = [ACCESS_REPORT, INCIDENT_REPORT];

pub fn audience(app: Uuid) -> String {
    format!("urn:bank:reports:{app}")
}

pub fn valid_policy(scopes: &[String]) -> bool {
    !scopes.is_empty()
        && scopes.len() <= SCOPES.len()
        && scopes
            .iter()
            .enumerate()
            .all(|(i, scope)| SCOPES.contains(&scope.as_str()) && !scopes[..i].contains(scope))
}

pub fn allows(policy: &[String], requested: &str) -> bool {
    let scopes: Vec<_> = requested.split(' ').map(str::to_owned).collect();
    valid_policy(&scopes) && scopes.iter().all(|s| policy.contains(s))
}

#[derive(Serialize, Deserialize)]
pub enum GrantType {
    #[serde(rename = "client_credentials")]
    ClientCredentials,
}

/// The service subject namespace cannot collide with user UUIDs.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccess {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub client_id: Uuid,
    pub grant_type: GrantType,
    pub credential_version: i64,
    pub scope: String,
    pub jti: Uuid,
    pub iat: i64,
    pub exp: i64,
}

impl ServiceAccess {
    pub fn subject(id: Uuid) -> String {
        format!("service:{id}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_are_explicit_unique_and_service_only() {
        let policy = vec![ACCESS_REPORT.to_owned()];
        assert!(allows(&policy, ACCESS_REPORT));
        for invalid in [
            "",
            "reports:access reports:access",
            "reports:access ",
            "reports:incidents",
            "payments:approve",
            "openid",
            "offline_access",
            "*",
        ] {
            assert!(!allows(&policy, invalid));
        }
        assert!(!valid_policy(&["email".into()]));
        assert!(allows(
            &SCOPES.map(str::to_owned),
            "reports:incidents reports:access"
        ));
    }
}
