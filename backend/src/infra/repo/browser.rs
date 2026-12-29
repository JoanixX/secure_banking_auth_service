//! First-party confidential browser backend. A browser holds only a random
//! handle. Rotation and replacement of the sealed pair commit together.
use anyhow::{anyhow, Result};
use chrono::{DateTime, Duration, Utc};
use rand::{rngs::OsRng, RngCore};
use ring::{aead, hmac};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::{
    core::error::{ServiceError, ServiceResult},
    core::ports::RevocationStore,
    domain::{
        oidc::{digest, random_token},
        user::{User, UserRole},
    },
    infra::passkeys::login::VerifiedAssertion,
    infra::security::token::{Claims, TokenService},
};

pub const MAX_AGE: i64 = 12 * 60 * 60;

pub struct BrowserStore {
    pool: PgPool,
    key: aead::LessSafeKey,
    csrf: hmac::Key,
}

#[derive(Serialize, Deserialize)]
struct Pair {
    access: String,
    refresh: String,
    claims: Claims,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct Device {
    id: Uuid,
    device: String,
    created_at: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

pub struct Active {
    pub id: Uuid,
    pub access: String,
}

#[derive(sqlx::FromRow)]
struct Session {
    id: Uuid,
    user_id: Uuid,
    sealed_pair: Vec<u8>,
    expires_at: DateTime<Utc>,
    renew_at: DateTime<Utc>,
}

impl BrowserStore {
    pub fn new(pool: PgPool, root: &[u8; 32]) -> Self {
        let root = hmac::Key::new(hmac::HMAC_SHA256, root);
        let encryption = hmac::sign(&root, b"browser-session/encryption/v1");
        let csrf = hmac::sign(&root, b"browser-session/csrf/v1");
        Self {
            pool,
            key: aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::AES_256_GCM, encryption.as_ref())
                    .expect("256 bit key"),
            ),
            csrf: hmac::Key::new(hmac::HMAC_SHA256, csrf.as_ref()),
        }
    }

    pub fn csrf(&self, handle: &str) -> String {
        hex::encode(hmac::sign(&self.csrf, handle.as_bytes()))
    }

    fn seal(&self, handle: &str, pair: &Pair) -> Result<Vec<u8>> {
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        let mut data = serde_json::to_vec(pair)?;
        self.key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(handle.as_bytes()),
                &mut data,
            )
            .map_err(|_| anyhow!("session sealing failed"))?;
        data.extend_from_slice(&nonce);
        Ok(data)
    }

    fn open(&self, handle: &str, data: &mut [u8]) -> Result<Pair> {
        let pos = data
            .len()
            .checked_sub(12)
            .ok_or_else(|| anyhow!("invalid session"))?;
        let (body, nonce) = data.split_at_mut(pos);
        let clear = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce.try_into()?),
                aead::Aad::from(handle.as_bytes()),
                body,
            )
            .map_err(|_| anyhow!("invalid session"))?;
        Ok(serde_json::from_slice(clear)?)
    }

    pub async fn start(&self, tokens: &TokenService, user: &User, device: &str) -> Result<String> {
        Ok(self.start_login(tokens, user, device, None).await?)
    }

    pub(crate) async fn start_login(
        &self,
        tokens: &TokenService,
        user: &User,
        device: &str,
        assertion: Option<VerifiedAssertion>,
    ) -> ServiceResult<String> {
        let handle = random_token();
        let family = Uuid::new_v4();
        let expires = Utc::now() + Duration::seconds(MAX_AGE);
        let mut tx = self.pool.begin().await.map_err(anyhow::Error::from)?;
        sqlx::query(
            "SELECT id FROM users WHERE id=$1 AND security_epoch=$2 AND role=$3
                     AND is_active AND NOT incident_blocked AND password_hash=$4 AND token_version=$5 FOR SHARE",
        )
        .bind(user.id)
        .bind(user.security_epoch)
        .bind(user.role.as_str())
        .bind(&user.password_hash)
        .bind(user.token_version)
        .fetch_optional(&mut *tx)
        .await
        .map_err(anyhow::Error::from)?
        .ok_or(ServiceError::InvalidCredentials)?;
        if let Some(assertion) = assertion {
            assertion.commit(&mut tx, user.id, family).await?;
        }
        sqlx::query(
            "DELETE FROM browser_sessions WHERE user_id=$1 AND
             (expires_at<=clock_timestamp() OR last_seen<=clock_timestamp()-interval '30 minutes')",
        )
        .bind(user.id)
        .execute(&mut *tx)
        .await
        .map_err(anyhow::Error::from)?;
        let identity = Identity {
            user: user.id,
            role: user.role,
            epoch: user.security_epoch,
            version: user.token_version,
        };
        let pair = identity.mint(tokens)?;
        insert_refresh(&mut tx, family, Uuid::new_v4(), &pair, expires).await?;
        sqlx::query(
            "INSERT INTO browser_sessions(id,user_id,handle_hash,device,sealed_pair,renew_at,expires_at)
             VALUES($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(family)
        .bind(user.id)
        .bind(digest(&handle))
        .bind(device)
        .bind(self.seal(&handle,&pair)?)
        .bind(renewal(&pair)?)
        .bind(expires)
        .execute(&mut *tx).await.map_err(anyhow::Error::from)?;
        tx.commit().await.map_err(anyhow::Error::from)?;
        tracing::info!(user_id=%user.id,%family,"Browser signed in");
        Ok(handle)
    }

    pub async fn resume(
        &self,
        tokens: &TokenService,
        revocations: &dyn RevocationStore,
        handle: &str,
    ) -> Result<Option<Active>> {
        let hash = digest(handle);
        let mut tx = self.pool.begin().await?;
        // Acquire before reading the pair so other replicas see the successor.
        // No session row lock is held while waiting for user and refresh locks.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 21875))")
            .bind(&hash)
            .execute(&mut *tx)
            .await?;
        let Some(mut session) = sqlx::query_as::<_, Session>(
            "SELECT id,user_id,sealed_pair,renew_at,expires_at FROM browser_sessions
             WHERE handle_hash=$1 AND expires_at>clock_timestamp()
             AND last_seen>clock_timestamp()-interval '30 minutes'",
        )
        .bind(hash)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(None);
        };
        let mut pair = self.open(handle, &mut session.sealed_pair)?;
        let user = session.user_id;
        let c = &pair.claims;
        if c.user_id()? != user
            || (c.role.requires_mfa() && !c.mfa_verified)
            || revocations.has_cached_denial(c.jti).await?
        {
            return Ok(None);
        }
        if sqlx::query(
            "SELECT id FROM users WHERE id=$1 AND security_epoch=$2 AND role=$3 AND token_version=$4
                AND is_active AND NOT incident_blocked
                AND NOT EXISTS (SELECT 1 FROM revoked_access_tokens WHERE jti=$5) FOR SHARE",
        )
        .bind(user)
        .bind(c.security_epoch)
        .bind(c.role.as_str())
        .bind(c.ver)
        .bind(c.jti)
        .fetch_optional(&mut *tx)
        .await?
        .is_none()
        {
            return Ok(None);
        }
        match revocations.check_version(user, c.ver).await {
            Err(ServiceError::TokenRevoked) => return Ok(None),
            other => other?,
        }
        let Some(current) = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM refresh_tokens WHERE user_id=$1 AND family_id=$2 AND token_hash=$3
             AND used_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp()
             AND security_epoch=$4 AND mfa_verified=$5 FOR UPDATE",
        )
        .bind(user)
        .bind(session.id)
        .bind(digest(&pair.refresh))
        .bind(c.security_epoch)
        .bind(c.mfa_verified)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(None);
        };
        if session.renew_at <= Utc::now() {
            let id = Uuid::new_v4();
            let identity = Identity {
                user,
                role: c.role,
                version: c.ver,
                epoch: c.security_epoch,
            };
            pair = identity.mint(tokens)?;
            sqlx::query(
                "UPDATE refresh_tokens SET used_at=clock_timestamp(),replaced_by=$2 WHERE id=$1",
            )
            .bind(current)
            .bind(id)
            .execute(&mut *tx)
            .await?;
            insert_refresh(&mut tx, session.id, id, &pair, session.expires_at).await?;
            sqlx::query("UPDATE browser_sessions SET sealed_pair=$2,renew_at=$3 WHERE id=$1")
                .bind(session.id)
                .bind(self.seal(handle, &pair)?)
                .bind(renewal(&pair)?)
                .execute(&mut *tx)
                .await?;
        }
        // Keep the unspent credential and the incident electorate on the
        // same idle deadline as the browser, including after rotation.
        let seen = sqlx::query(
            "WITH touched AS (
                UPDATE browser_sessions SET last_seen=clock_timestamp()
                WHERE id=$1 AND expires_at>clock_timestamp()
                AND last_seen>clock_timestamp()-interval '30 minutes'
                RETURNING last_seen,expires_at
             )
             UPDATE refresh_tokens r
             SET expires_at=LEAST(t.expires_at,t.last_seen+interval '30 minutes')
             FROM touched t WHERE r.family_id=$1 AND r.used_at IS NULL AND r.revoked_at IS NULL",
        )
        .bind(session.id)
        .execute(&mut *tx)
        .await?;
        if seen.rows_affected() != 1 {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some(Active {
            id: session.id,
            access: pair.access,
        }))
    }

    pub async fn devices(&self, user: Uuid) -> Result<Vec<Device>> {
        Ok(sqlx::query_as(
            "SELECT b.id,b.device,b.created_at,b.last_seen,
                LEAST(b.expires_at,b.last_seen+interval '30 minutes') AS expires_at
             FROM browser_sessions b WHERE b.user_id=$1 AND b.expires_at>clock_timestamp()
               AND b.last_seen>clock_timestamp()-interval '30 minutes'
               AND EXISTS(SELECT 1 FROM refresh_tokens r WHERE r.family_id=b.id AND r.user_id=b.user_id
                   AND r.revoked_at IS NULL AND r.used_at IS NULL AND r.expires_at>clock_timestamp())
             ORDER BY b.last_seen DESC",
        )
        .bind(user)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn end(&self, user: Uuid, id: Uuid) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended(handle_hash, 21875))
             FROM browser_sessions WHERE id=$1 AND user_id=$2",
        )
        .bind(id)
        .bind(user)
        .execute(&mut *tx)
        .await?;
        let result = sqlx::query(
            "UPDATE refresh_tokens r SET revoked_at=clock_timestamp(),revoked_reason='logout'
             FROM browser_sessions b WHERE b.id=$1 AND b.user_id=$2 AND r.user_id=b.user_id
             AND r.family_id=b.id AND r.revoked_at IS NULL",
        )
        .bind(id)
        .bind(user)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }
}

struct Identity {
    user: Uuid,
    role: UserRole,
    epoch: i64,
    version: i64,
}

impl Identity {
    fn mint(&self, tokens: &TokenService) -> Result<Pair> {
        let (access, claims) = tokens.issue_at_epoch(
            self.user,
            self.role,
            self.version,
            self.role.requires_mfa(),
            self.epoch,
        )?;
        Ok(Pair {
            access,
            claims,
            refresh: tokens.issue_refresh_token().raw,
        })
    }
}

fn renewal(pair: &Pair) -> Result<DateTime<Utc>> {
    Ok(pair
        .claims
        .expires_at()
        .ok_or_else(|| anyhow!("invalid token expiry"))?
        - Duration::seconds(30))
}

async fn insert_refresh(
    conn: &mut PgConnection,
    family: Uuid,
    id: Uuid,
    pair: &Pair,
    expires: DateTime<Utc>,
) -> Result<()> {
    let c = &pair.claims;
    // Base64url digests cannot match the hex digests used by the direct
    // refresh endpoint. Only the browser backend can rotate this family.
    sqlx::query(
        "INSERT INTO refresh_tokens(id,user_id,family_id,token_hash,issued_at,
             expires_at,mfa_verified,security_epoch)
         VALUES($1,$2,$3,$4,clock_timestamp(),
             LEAST($5::timestamptz,clock_timestamp()+interval '30 minutes'),$6,$7)",
    )
    .bind(id)
    .bind(c.user_id()?)
    .bind(family)
    .bind(digest(&pair.refresh))
    .bind(expires)
    .bind(c.mfa_verified)
    .bind(c.security_epoch)
    .execute(conn)
    .await?;
    Ok(())
}
