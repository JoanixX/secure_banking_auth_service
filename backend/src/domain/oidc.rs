//! Invariants for the authorization code profile.
use data_encoding::BASE64URL_NOPAD;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use super::user::UserRole;

pub const SCOPES: [&str; 5] = [
    "offline_access",
    "openid",
    "email",
    "payments:read",
    "payments:approve",
];
pub const LIFETIME: i64 = 300;

pub fn random_token() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    BASE64URL_NOPAD.encode(&bytes)
}

pub fn digest(value: &str) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(value.as_bytes()))
}

pub fn verifier_valid(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

pub fn secure_url(value: &str) -> bool {
    if value.len() > 2048 || value.bytes().any(|b| !b.is_ascii_graphic() || b == b'\\') {
        return false;
    }
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.as_str() == value
        && (url.scheme() == "https"
            || (url.scheme() == "http"
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))))
}

pub fn valid_scopes(scopes: &[String], team: Option<Uuid>) -> bool {
    scopes.iter().any(|s| s != "offline_access")
        && scopes.len() <= SCOPES.len()
        && scopes.iter().enumerate().all(|(i, s)| {
            SCOPES.contains(&s.as_str())
                && !scopes[..i].contains(s)
                && (!s.starts_with("payments:") || team.is_some())
        })
        && (!has(scopes, "email") || has(scopes, "openid"))
}

pub fn has(scopes: &[String], scope: &str) -> bool {
    scopes.iter().any(|s| s == scope)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub client_id: Uuid,
    pub response_type: String,
    pub redirect_uri: String,
    pub state: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
}

impl Authorization {
    pub fn valid(&self) -> bool {
        let opaque =
            |v: &str| (1..=256).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_graphic());
        self.response_type == "code"
            && opaque(&self.state)
            && match self.prompt.as_deref() {
                Some("consent") => true,
                None => !self.scope.split(' ').any(|v| v == "offline_access"),
                _ => false,
            }
            && self.nonce.as_deref().is_none_or(opaque)
            && (self.scope.split(' ').any(|s| s == "openid") == self.nonce.is_some())
            && self.code_challenge_method == "S256"
            && self.code_challenge.len() == 43
            && BASE64URL_NOPAD
                .decode(self.code_challenge.as_bytes())
                .is_ok()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Grant {
    pub sub: Uuid,
    pub role: UserRole,
    pub security_epoch: i64,
    #[serde(rename = "rev", default)]
    pub ver: i64,
    pub auth_time: i64,
    pub scope: String,
    pub nonce: Option<String>,
}

impl Grant {
    pub fn renewable(&self) -> bool {
        self.scope.split(' ').any(|s| s == "offline_access")
    }
}

#[derive(Serialize, Deserialize)]
pub struct Access {
    pub iss: String,
    pub aud: String,
    pub client_id: Uuid,
    pub team_id: Option<Uuid>,
    pub jti: Uuid,
    pub sid: String,
    pub iat: i64,
    pub exp: i64,
    #[serde(flatten)]
    pub grant: Grant,
}

pub fn audience(id: Uuid) -> String {
    format!("urn:bank:application:{id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforce_callback_boundaries() {
        for url in ["https://bank.example/callback", "http://[::1]:8080/cb"] {
            assert!(secure_url(url));
        }
        for url in [
            "http://localhost.example/cb",
            "https://user@bank.example/cb",
            "https://bank.example/cb#",
            "https://bank.example/cb?code=x",
            "https://bank.example/a/../cb",
            "https://bank.example/\ncb",
            "javascript:alert(1)",
        ] {
            assert!(!secure_url(url));
        }
    }

    #[test]
    fn match_rfc7636_appendix_b() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert!(verifier_valid(verifier));
        assert_eq!(
            digest(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert!(!verifier_valid(&"x".repeat(42)));
        assert!(!verifier_valid(&"x".repeat(129)));
        assert!(!verifier_valid(&format!("{verifier}=")));
    }
}
