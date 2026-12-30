//! Token minting and verification.
//!
//! The service runs two token types on purpose. Access tokens are stateless
//! JWTs with a short life: cheap to verify, impossible to look up, and
//! worthless soon after they leak. Refresh tokens are opaque random strings
//! whose authoritative copy lives server-side: expensive to verify, but
//! revocable at any moment. Neither property is available in one token, so the
//! service carries both.

use anyhow::{anyhow, Result};
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::domain::user::UserRole;

/// Registered claims and session security context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Subject: the user id.
    pub sub: String,
    /// Issuer, checked on every verification.
    pub iss: String,
    /// Audience, checked on every verification.
    pub aud: String,
    /// The role at issuance must still match the live account.
    pub role: UserRole,
    pub exp: i64,
    pub iat: i64,
    /// Unique token id. JWTs cannot be withdrawn before they expire, so each
    /// one carries an identifier that a deny list can name.
    pub jti: Uuid,
    /// The user's token version at issuance. Incrementing the stored version
    /// invalidates every token that carries a lower one, which is how an
    /// unbounded number of live tokens is retired with a single write.
    #[serde(rename = "rev")]
    pub ver: i64,
    #[serde(default)]
    pub security_epoch: i64,
    /// Legacy access tokens predate second-factor verification.
    #[serde(default)]
    pub mfa_verified: bool,
}

impl Claims {
    pub fn user_id(&self) -> Result<Uuid> {
        Uuid::parse_str(&self.sub).map_err(|e| anyhow!("token subject is not a user id: {e}"))
    }

    pub fn issued_at(&self) -> Option<DateTime<Utc>> {
        DateTime::from_timestamp(self.iat, 0)
    }

    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        DateTime::from_timestamp(self.exp, 0)
    }
}

/// An opaque credential: the value handed to the client, and the digest kept
/// on the server. The raw value is never stored.
pub struct OpaqueToken {
    pub raw: String,
    pub hash: String,
}

pub struct TokenService {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    validation: Validation,
    issuer: String,
    audience: String,
    access_ttl: Duration,
}

impl TokenService {
    pub fn new(secret: &str, issuer: String, audience: String, access_ttl_minutes: i64) -> Self {
        // `Validation::default()` checks the signature and expiry and nothing
        // else, which would accept a token minted by any service that happens
        // to share the secret. Issuer and audience are required here so a token
        // is only accepted by the service it was addressed to.
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(std::slice::from_ref(&issuer));
        validation.set_audience(std::slice::from_ref(&audience));
        validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);
        validation.leeway = 0;

        Self {
            encoding_key: EncodingKey::from_secret(secret.as_bytes()),
            decoding_key: DecodingKey::from_secret(secret.as_bytes()),
            validation,
            issuer,
            audience,
            access_ttl: Duration::minutes(access_ttl_minutes),
        }
    }

    pub fn access_ttl(&self) -> Duration {
        self.access_ttl
    }

    /// Mint a signed access token for a user in a role.
    ///
    /// `token_version` is read from the account by the caller and
    /// stamped into the claims, so that a later increment can retire this token
    /// without needing to know it exists.
    pub fn issue_access_token(
        &self,
        user_id: Uuid,
        role: UserRole,
        token_version: i64,
        mfa_verified: bool,
    ) -> Result<(String, Claims)> {
        self.issue_at_epoch(user_id, role, token_version, mfa_verified, 0)
    }

    pub fn issue_at_epoch(
        &self,
        user_id: Uuid,
        role: UserRole,
        token_version: i64,
        mfa_verified: bool,
        security_epoch: i64,
    ) -> Result<(String, Claims)> {
        let now = Utc::now();
        let claims = Claims {
            security_epoch,
            sub: user_id.to_string(),
            iss: self.issuer.clone(),
            aud: self.audience.clone(),
            role,
            iat: now.timestamp(),
            exp: (now + self.access_ttl).timestamp(),
            jti: Uuid::new_v4(),
            ver: token_version,
            mfa_verified,
        };

        let token = encode(&Header::new(Algorithm::HS256), &claims, &self.encoding_key)
            .map_err(|e| anyhow!("failed to sign access token: {e}"))?;

        Ok((token, claims))
    }

    /// Verify signature, expiry, issuer and audience. Says nothing about
    /// revocation — that is the revocation store's job, one layer up.
    pub fn verify_access_token(&self, token: &str) -> Result<Claims> {
        let claims = decode::<Claims>(token, &self.decoding_key, &self.validation)
            .map_err(|e| anyhow!("access token rejected: {e}"))?
            .claims;
        // The library accepts equality at second precision. Treat exp as
        // an exclusive boundary, including when a Redis denial just expired.
        anyhow::ensure!(claims.exp > Utc::now().timestamp(), "access token expired");
        Ok(claims)
    }

    /// Generate a refresh token from 32 bytes of OS entropy.
    ///
    /// The value carries no structure at all: it cannot be forged from a
    /// leaked signing key, and it means nothing without the server row it
    /// points at.
    pub fn issue_refresh_token(&self) -> OpaqueToken {
        Self::issue_opaque_token(hash_refresh_token)
    }

    pub fn issue_invitation_token(&self) -> OpaqueToken {
        Self::issue_opaque_token(hash_invitation_token)
    }

    fn issue_opaque_token(digest: fn(&str) -> String) -> OpaqueToken {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let raw = hex::encode(bytes);
        let hash = digest(&raw);

        OpaqueToken { raw, hash }
    }
}

/// Keep invitation digests in a separate namespace from session credentials.
pub fn hash_invitation_token(raw: &str) -> String {
    hex::encode(
        Sha256::new()
            .chain_update(b"invitation:")
            .chain_update(raw)
            .finalize(),
    )
}

/// Digest a refresh token for storage and lookup.
///
/// SHA-256 without a salt is deliberate here, and is not the same decision as
/// password storage: the input is 256 bits of uniform entropy, so there is no
/// guessable space to slow an attacker down in, and lookup has to be a single
/// indexed equality match. What this buys is that a leaked database still
/// contains no usable session credentials.
pub fn hash_refresh_token(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> TokenService {
        TokenService::new(
            "test-secret-value-for-unit-tests",
            "secure-auth-service".into(),
            "banking-api".into(),
            15,
        )
    }

    #[test]
    fn reject_a_legacy_counter_even_when_its_value_matches() {
        let service = service();
        let (_, claims) = service
            .issue_access_token(Uuid::new_v4(), UserRole::User, 1, false)
            .unwrap();
        let mut legacy = serde_json::to_value(claims).unwrap();
        let revision = legacy.as_object_mut().unwrap().remove("rev").unwrap();
        legacy["ver"] = revision;
        let token = encode(
            &Header::new(Algorithm::HS256),
            &legacy,
            &service.encoding_key,
        )
        .unwrap();
        assert!(service.verify_access_token(&token).is_err());
    }

    #[test]
    fn a_minted_token_verifies_and_carries_its_claims() {
        let service = service();
        let user_id = Uuid::new_v4();
        let (token, minted) = service
            .issue_access_token(user_id, UserRole::Moderator, 0, false)
            .unwrap();

        let claims = service.verify_access_token(&token).unwrap();
        assert_eq!(claims.user_id().unwrap(), user_id);
        assert_eq!(claims.role, UserRole::Moderator);
        assert_eq!(claims.jti, minted.jti);
        assert_eq!(claims.iss, "secure-auth-service");
        assert_eq!(claims.aud, "banking-api");
        assert_eq!(claims.ver, 0);
    }

    #[test]
    fn every_token_gets_its_own_jti() {
        let service = service();
        let user_id = Uuid::new_v4();
        let (_, first) = service
            .issue_access_token(user_id, UserRole::User, 0, false)
            .unwrap();
        let (_, second) = service
            .issue_access_token(user_id, UserRole::User, 0, false)
            .unwrap();
        assert_ne!(first.jti, second.jti);
    }

    #[test]
    fn a_token_signed_with_another_secret_is_rejected() {
        let other = TokenService::new(
            "a-different-secret-entirely",
            "secure-auth-service".into(),
            "banking-api".into(),
            15,
        );
        let (token, _) = other
            .issue_access_token(Uuid::new_v4(), UserRole::User, 0, false)
            .unwrap();

        assert!(service().verify_access_token(&token).is_err());
    }

    #[test]
    fn a_token_for_another_audience_is_rejected() {
        let foreign = TokenService::new(
            "test-secret-value-for-unit-tests",
            "secure-auth-service".into(),
            "some-other-api".into(),
            15,
        );
        let (token, _) = foreign
            .issue_access_token(Uuid::new_v4(), UserRole::User, 0, false)
            .unwrap();

        // Same secret, same issuer, different audience: sharing a signing key
        // is no longer enough to be believed.
        assert!(service().verify_access_token(&token).is_err());
    }

    #[test]
    fn a_token_from_another_issuer_is_rejected() {
        let foreign = TokenService::new(
            "test-secret-value-for-unit-tests",
            "some-other-issuer".into(),
            "banking-api".into(),
            15,
        );
        let (token, _) = foreign
            .issue_access_token(Uuid::new_v4(), UserRole::User, 0, false)
            .unwrap();

        assert!(service().verify_access_token(&token).is_err());
    }

    #[test]
    fn reject_the_expiration_second_and_malformed_identifiers() {
        let service = service();
        let (_, claims) = service
            .issue_access_token(Uuid::new_v4(), UserRole::User, 0, false)
            .unwrap();
        let sign = |claims: &serde_json::Value| {
            encode(
                &Header::new(Algorithm::HS256),
                claims,
                &service.encoding_key,
            )
            .unwrap()
        };
        let mut invalid = serde_json::to_value(claims).unwrap();
        assert!(invalid["jti"].is_string());
        let mut expired = invalid.clone();
        expired["exp"] = Utc::now().timestamp().into();
        assert!(service.verify_access_token(&sign(&expired)).is_err());
        invalid["jti"] = "invalid".into();
        assert!(service.verify_access_token(&sign(&invalid)).is_err());
    }

    #[test]
    fn an_expired_token_is_rejected() {
        let expired = TokenService::new(
            "test-secret-value-for-unit-tests",
            "secure-auth-service".into(),
            "banking-api".into(),
            -1,
        );
        let (token, _) = expired
            .issue_access_token(Uuid::new_v4(), UserRole::User, 0, false)
            .unwrap();

        assert!(service().verify_access_token(&token).is_err());
    }

    #[test]
    fn refresh_tokens_are_unpredictable_and_stored_only_as_digests() {
        let service = service();
        let first = service.issue_refresh_token();
        let second = service.issue_refresh_token();

        assert_ne!(first.raw, second.raw);
        assert_eq!(first.raw.len(), 64, "32 bytes of entropy, hex encoded");
        assert_ne!(first.hash, first.raw);
        assert_eq!(first.hash, hash_refresh_token(&first.raw));
    }
}
