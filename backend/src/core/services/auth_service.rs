//! Registration, sign-in, rotation and revocation. All of the security
//! decisions the service makes live here; the HTTP layer only translates.

use std::sync::{Arc, OnceLock};

use chrono::{Duration, Utc};
use serde::Serialize;
use tracing::{info, warn};
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::{
    LoginProtection, RefreshTokenRepository, RevocationStore, UserRepository,
};
use crate::domain::invitation::Invitation;
use crate::domain::session::{RefreshTokenRecord, RevocationReason};
use crate::domain::user::{normalize_email, User, UserRole};
use crate::infra::security::hashing;
use crate::infra::security::token::{
    hash_invitation_token, hash_refresh_token, Claims, TokenService,
};

pub const MIN_PASSWORD_LENGTH: usize = 8;

/// What a successful sign-in or rotation hands back.
#[derive(Debug, Clone, Serialize)]
pub struct IssuedTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    /// Access-token lifetime in seconds.
    pub expires_in: i64,
}

#[derive(Serialize)]
pub struct IssuedInvitation {
    pub id: Uuid,
    pub invitation_token: String,
    pub expires_at: chrono::DateTime<Utc>,
}

pub struct AuthService {
    users: Arc<dyn UserRepository>,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    revocations: Arc<dyn RevocationStore>,
    tokens: Arc<TokenService>,
    refresh_ttl: Duration,
    protection: Arc<dyn LoginProtection>,
    hash_slots: Arc<tokio::sync::Semaphore>,
}

impl AuthService {
    pub fn new(
        users: Arc<dyn UserRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        revocations: Arc<dyn RevocationStore>,
        tokens: Arc<TokenService>,
        refresh_ttl_days: i64,
        protection: Arc<dyn LoginProtection>,
    ) -> Self {
        Self {
            users,
            refresh_tokens,
            revocations,
            tokens,
            refresh_ttl: Duration::days(refresh_ttl_days),
            protection,
            hash_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        }
    }

    pub async fn invite(&self, actor: Uuid, email: &str) -> ServiceResult<IssuedInvitation> {
        let email = normalize_email(email);
        validate_email(&email)?;
        let token = self.tokens.issue_invitation_token();
        let invitation = Invitation {
            id: Uuid::new_v4(),
            email,
            token_hash: token.hash,
            issued_by: actor,
            expires_at: Utc::now() + Duration::hours(24),
        };
        self.users.issue_invitation(&invitation).await?;
        info!(actor_id = %actor, invitation_id = %invitation.id, "invitation issued");
        Ok(IssuedInvitation {
            id: invitation.id,
            invitation_token: token.raw,
            expires_at: invitation.expires_at,
        })
    }

    pub async fn revoke_invitation(&self, actor: Uuid, id: Uuid) -> ServiceResult<()> {
        self.users.revoke_invitation(id, actor).await?;
        info!(actor_id = %actor, invitation_id = %id, "invitation revoked");
        Ok(())
    }

    pub async fn register(
        &self,
        email: &str,
        password: &str,
        invitation_token: &str,
    ) -> ServiceResult<User> {
        let email = normalize_email(email);
        validate_credentials(&email, password)?;
        let digest = hash_invitation_token(invitation_token);
        self.users.check_invitation(&email, &digest).await?;
        let password_hash = hashing::hash_password(password)?;
        let user = User::new(email, password_hash, UserRole::User);
        let created = self.users.create_invited(&user, &digest).await?;
        info!(user_id = %created.id, "invitation redeemed");
        Ok(created)
    }

    /// Only the composition root may provision the initial administrator.
    pub(crate) async fn bootstrap_admin(&self, email: &str, password: &str) -> ServiceResult<User> {
        let email = normalize_email(email);
        validate_credentials(&email, password)?;
        if self.users.find_by_email(&email).await?.is_some() {
            return Err(ServiceError::EmailAlreadyRegistered);
        }
        let user = User::new(
            email,
            hashing::hash_password(password)?,
            UserRole::SuperAdmin,
        );
        self.users.create(&user).await
    }

    pub async fn check_session(&self, id: Uuid, claims: &Claims) -> ServiceResult<()> {
        let current = self
            .users
            .find_by_id(id)
            .await?
            .ok_or(ServiceError::TokenRevoked)?;
        if !current.is_active
            || current.role != claims.role
            || current.security_epoch != claims.security_epoch
        {
            return Err(ServiceError::TokenRevoked);
        }
        Ok(())
    }

    pub async fn step_up(
        &self,
        id: Uuid,
        password: &str,
        totp: Option<&str>,
        peer: std::net::IpAddr,
    ) -> ServiceResult<User> {
        let user = self
            .users
            .find_by_id(id)
            .await?
            .ok_or(ServiceError::AccessDenied)?;
        let verified = self.authenticate(&user.email, password, totp, peer).await?;
        if verified.id != id {
            return Err(ServiceError::AccessDenied);
        }
        Ok(verified)
    }

    /// Only a verified assertion may select an account for passwordless
    /// login. Reuse the account budget and mandatory administrator factor.
    pub(crate) async fn authorize_passkey(
        &self,
        assertion: &crate::infra::passkeys::login::VerifiedAssertion,
        totp: Option<&str>,
        peer: std::net::IpAddr,
    ) -> ServiceResult<User> {
        let user = self
            .users
            .find_by_id(assertion.user())
            .await?
            .filter(|user| user.is_active)
            .ok_or(ServiceError::InvalidCredentials)?;
        self.protection.admit(&user.email, peer).await?;
        self.require_second_factor(&user, totp).await?;
        Ok(user)
    }

    async fn require_second_factor(&self, user: &User, totp: Option<&str>) -> ServiceResult<()> {
        if user.role.requires_mfa() {
            self.protection
                .verify_totp(user.id, totp.unwrap_or_default())
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn authenticate(
        &self,
        email: &str,
        password: &str,
        totp: Option<&str>,
        peer: std::net::IpAddr,
    ) -> ServiceResult<User> {
        let email = normalize_email(email);
        self.protection.admit(&email, peer).await?;
        let user = self.users.find_by_email(&email).await?;

        // Retain capacity until the blocking job exits, even if the client
        // disconnects. Unknown addresses still pay for a decoy verification.
        let permit = self
            .hash_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ServiceError::LoginUnavailable)?;
        let hash = user.as_ref().map(|u| u.password_hash.clone());
        let password = password.to_owned();
        let valid = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hashing::verify_password(&password, hash.as_deref().unwrap_or_else(|| decoy_hash()))
        })
        .await
        .map_err(anyhow::Error::from)??;
        let user = user
            .filter(|_| valid)
            .ok_or(ServiceError::InvalidCredentials)?;

        if !user.is_active {
            return Err(ServiceError::AccountDeactivated);
        }

        self.require_second_factor(&user, totp).await?;
        Ok(user)
    }

    pub async fn login(
        &self,
        email: &str,
        password: &str,
        totp: Option<&str>,
        peer: std::net::IpAddr,
    ) -> ServiceResult<IssuedTokens> {
        let user = self.authenticate(email, password, totp, peer).await?;
        let mfa_verified = user.role.requires_mfa();
        // A sign-in opens a new rotation chain. Chains are independent, so
        // revoking the one belonging to a stolen token does not sign the user
        // out of their other devices.
        let family_id = Uuid::new_v4();
        let issued = self.issue_pair(&user, family_id, mfa_verified).await?;

        info!(user_id = %user.id, %family_id, "user signed in");
        Ok(issued)
    }

    /// Exchange a refresh token for a fresh pair, invalidating the presented one.
    ///
    /// Rotation is what makes theft detectable: because each token is
    /// exchangeable exactly once, a second exchange proves that two parties
    /// hold tokens from the same chain. The service cannot tell which one is
    /// the thief, so it revokes the entire chain and forces a fresh sign-in.
    pub async fn refresh(&self, presented: &str) -> ServiceResult<IssuedTokens> {
        let now = Utc::now();
        let token_hash = hash_refresh_token(presented);

        let Some(record) = self.refresh_tokens.find_by_hash(&token_hash).await? else {
            return Err(ServiceError::InvalidRefreshToken);
        };

        if record.is_consumed() {
            self.burn_family(&record, RevocationReason::ReuseDetected)
                .await?;
            warn!(
                user_id = %record.user_id,
                family_id = %record.family_id,
                "refresh token reuse detected; session family revoked"
            );
            return Err(ServiceError::RefreshTokenReuseDetected);
        }

        if record.is_revoked() || record.is_expired(now) {
            return Err(ServiceError::InvalidRefreshToken);
        }

        let Some(user) = self.users.find_by_id(record.user_id).await? else {
            return Err(ServiceError::InvalidRefreshToken);
        };

        if !user.is_active {
            return Err(ServiceError::AccountDeactivated);
        }

        if user.security_epoch != record.security_epoch
            || (user.role.requires_mfa() && !record.mfa_verified)
        {
            return Err(ServiceError::InvalidRefreshToken);
        }

        let successor = self.new_refresh_record(&user, record.family_id, record.mfa_verified);
        let (raw_refresh, successor_record) = successor;

        // The repository consumes the presented row and inserts its successor
        // atomically. A `false` here means another request consumed the same
        // row first, which is the concurrent form of the reuse above and gets
        // the same treatment.
        if !self
            .refresh_tokens
            .rotate(record.id, &successor_record)
            .await?
        {
            self.burn_family(&record, RevocationReason::ReuseDetected)
                .await?;
            warn!(
                user_id = %record.user_id,
                family_id = %record.family_id,
                "concurrent refresh of one token; session family revoked"
            );
            return Err(ServiceError::RefreshTokenReuseDetected);
        }

        let access_token = self.mint_access_token(&user, record.mfa_verified).await?;

        Ok(IssuedTokens {
            access_token: access_token.0,
            refresh_token: raw_refresh,
            token_type: "Bearer",
            expires_in: access_token.1,
        })
    }

    /// End the caller's current session: deny the access token now, and close
    /// the rotation chain the refresh token belongs to.
    pub async fn logout(
        &self,
        claims: &Claims,
        presented_refresh: Option<&str>,
    ) -> ServiceResult<()> {
        let expires_at = claims
            .expires_at()
            .ok_or_else(|| ServiceError::Internal(anyhow::anyhow!("token carries no expiry")))?;
        self.revocations.revoke_jti(&claims.jti, expires_at).await?;

        if let Some(presented) = presented_refresh {
            let token_hash = hash_refresh_token(presented);
            if let Some(record) = self.refresh_tokens.find_by_hash(&token_hash).await? {
                // Only the owner of a chain may close it, otherwise a stolen
                // refresh token would double as a denial-of-service tool
                // against its rightful holder.
                if record.user_id == claims.user_id().map_err(ServiceError::Internal)? {
                    self.refresh_tokens
                        .revoke_family(record.family_id, RevocationReason::Logout, Utc::now())
                        .await?;
                }
            }
        }

        Ok(())
    }

    /// Revoke every session the user holds, everywhere.
    pub async fn logout_all(&self, user_id: Uuid, reason: RevocationReason) -> ServiceResult<()> {
        self.refresh_tokens
            .revoke_all_for_user(user_id, reason, Utc::now())
            .await?;
        self.invalidate_issued_tokens(user_id).await?;

        info!(%user_id, reason = reason.as_str(), "all sessions revoked");
        Ok(())
    }

    pub async fn change_password(
        &self,
        user_id: Uuid,
        current_password: &str,
        new_password: &str,
    ) -> ServiceResult<()> {
        let user = self
            .users
            .find_by_id(user_id)
            .await?
            .ok_or(ServiceError::UserNotFound(user_id))?;

        if !hashing::verify_password(current_password, &user.password_hash)
            .map_err(ServiceError::Internal)?
        {
            return Err(ServiceError::InvalidCredentials);
        }

        if new_password.chars().count() < MIN_PASSWORD_LENGTH {
            return Err(ServiceError::Validation(format!(
                "password must be at least {MIN_PASSWORD_LENGTH} characters"
            )));
        }

        let password_hash = hashing::hash_password(new_password).map_err(ServiceError::Internal)?;
        self.users
            .update_password_hash(user_id, &password_hash, user.security_epoch)
            .await?;

        // Changing a password is the one action a user takes when they believe
        // someone else has their credentials, so it has to invalidate whatever
        // that someone else is already holding. Every refresh chain closes and
        // every live access token stops being accepted.
        self.logout_all(user_id, RevocationReason::PasswordChanged)
            .await
    }

    /// Retire every access token the user currently holds.
    ///
    /// Tokens issued after this call carry the new version and are unaffected,
    /// so a sign-in that happens immediately afterwards works — which a
    /// timestamp-based marker could not guarantee.
    pub(crate) async fn invalidate_issued_tokens(&self, user_id: Uuid) -> ServiceResult<()> {
        self.revocations
            .bump_token_version(user_id, self.refresh_ttl)
            .await
            .map(|_| ())
    }

    async fn burn_family(
        &self,
        record: &RefreshTokenRecord,
        reason: RevocationReason,
    ) -> ServiceResult<()> {
        self.refresh_tokens
            .revoke_family(record.family_id, reason, Utc::now())
            .await?;
        // Closing the chain stops future refreshes, but the access token that
        // was handed out alongside the stolen refresh token is still valid on
        // its own. Bumping the version retires it too.
        self.invalidate_issued_tokens(record.user_id).await
    }

    async fn issue_pair(
        &self,
        user: &User,
        family_id: Uuid,
        mfa_verified: bool,
    ) -> ServiceResult<IssuedTokens> {
        let (access_token, expires_in) = self.mint_access_token(user, mfa_verified).await?;

        let (raw_refresh, record) = self.new_refresh_record(user, family_id, mfa_verified);
        self.refresh_tokens.insert(&record).await?;

        Ok(IssuedTokens {
            access_token,
            refresh_token: raw_refresh,
            token_type: "Bearer",
            expires_in,
        })
    }

    /// Mint an access token stamped with the user's current token version.
    async fn mint_access_token(
        &self,
        user: &User,
        mfa_verified: bool,
    ) -> ServiceResult<(String, i64)> {
        let version = self.revocations.token_version(user.id).await?;
        let (token, claims) = self
            .tokens
            .issue_at_epoch(
                user.id,
                user.role,
                version,
                mfa_verified,
                user.security_epoch,
            )
            .map_err(ServiceError::Internal)?;

        Ok((token, claims.exp - claims.iat))
    }

    fn new_refresh_record(
        &self,
        user: &User,
        family_id: Uuid,
        mfa_verified: bool,
    ) -> (String, RefreshTokenRecord) {
        let now = Utc::now();
        let opaque = self.tokens.issue_refresh_token();

        let record = RefreshTokenRecord {
            id: Uuid::new_v4(),
            user_id: user.id,
            security_epoch: user.security_epoch,
            family_id,
            mfa_verified,
            token_hash: opaque.hash,
            issued_at: now,
            expires_at: now + self.refresh_ttl,
            used_at: None,
            revoked_at: None,
            revoked_reason: None,
            replaced_by: None,
        };

        (opaque.raw, record)
    }
}

fn validate_email(email: &str) -> ServiceResult<()> {
    if !validator::validate_email(email)
        || !email
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domain.contains('.'))
    {
        return Err(ServiceError::Validation(
            "email address is not valid".into(),
        ));
    }
    Ok(())
}

fn validate_credentials(email: &str, password: &str) -> ServiceResult<()> {
    validate_email(email)?;
    if password.chars().count() < MIN_PASSWORD_LENGTH {
        return Err(ServiceError::Validation(format!(
            "password must be at least {MIN_PASSWORD_LENGTH} characters"
        )));
    }

    Ok(())
}

/// A hash of a fixed string, computed once, used only to spend the same time on
/// an unknown address as on a known one.
fn decoy_hash() -> &'static str {
    static DECOY: OnceLock<String> = OnceLock::new();
    DECOY.get_or_init(|| {
        hashing::hash_password("decoy-password-for-constant-time-login")
            .expect("hashing a fixed string cannot fail")
    })
}
