//! Operator provisioning and single-use RFC 6238 time steps.
use anyhow::{anyhow, ensure, Result};
use chrono::Utc;
use data_encoding::BASE32;
use rand::{rngs::OsRng, RngCore};
use ring::{aead, hmac};
use sqlx::PgPool;
use subtle::ConstantTimeEq;
use tracing::{info, warn};
use uuid::Uuid;

use crate::core::error::{ServiceError, ServiceResult};
use crate::domain::user::normalize_email;

pub struct TotpStore {
    pool: PgPool,
    key: aead::LessSafeKey,
}

impl TotpStore {
    pub fn new(pool: PgPool, key: &[u8; 32]) -> Self {
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, key).expect("32-byte AES key");
        Self {
            pool,
            key: aead::LessSafeKey::new(key),
        }
    }

    /// Only the local operator command may reveal a newly generated seed.
    pub async fn provision(&self, email: &str) -> Result<String> {
        let mut tx = self.pool.begin().await?;
        let id: Uuid = sqlx::query_scalar(
            "SELECT id FROM users WHERE email = $1 AND is_active
             AND role IN ('admin', 'super_admin') FOR UPDATE",
        )
        .bind(normalize_email(email))
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| anyhow!("active administrator required"))?;

        let mut seed = [0u8; 20];
        OsRng.fill_bytes(&mut seed);
        let sealed = seal(&self.key, id, &seed)?;
        let result = sqlx::query(
            "INSERT INTO admin_totp (user_id, sealed_seed) VALUES ($1, $2)
             ON CONFLICT (user_id) DO UPDATE
             SET sealed_seed = EXCLUDED.sealed_seed, provisioned_at = now()
             WHERE admin_totp.last_step IS NULL
               AND admin_totp.provisioned_at <= now() - interval '10 minutes'",
        )
        .bind(id)
        .bind(sealed)
        .execute(&mut *tx)
        .await?;
        ensure!(
            result.rows_affected() == 1,
            "factor already active or setup still pending"
        );
        tx.commit().await?;
        info!(event = "totp_provisioned", user_id = %id, "administrator setup started");
        Ok(BASE32.encode(&seed))
    }

    pub async fn verify(&self, id: Uuid, code: &str) -> ServiceResult<()> {
        let sealed: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT sealed_seed FROM admin_totp WHERE user_id = $1
             AND (last_step IS NOT NULL OR provisioned_at > now() - interval '10 minutes')",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(anyhow::Error::from)?;
        let sealed = sealed.ok_or(ServiceError::MfaSetupRequired)?;
        if code.is_empty() {
            return Err(ServiceError::MfaRequired);
        }
        let seed = open(&self.key, id, &sealed)?;
        let Some(step) = matching_step(&seed, Utc::now().timestamp() / 30, code) else {
            warn!(event = "totp_invalid", user_id = %id, "second factor rejected");
            return Err(ServiceError::InvalidCredentials);
        };

        // Bind the write to the seed we read. Concurrent attempts for the same
        // step and late submissions for a replaced setup cannot both succeed.
        let consumed = sqlx::query(
            "UPDATE admin_totp SET last_step = $2
             WHERE user_id = $1 AND sealed_seed = $3
               AND (last_step < $2 OR (last_step IS NULL
                    AND provisioned_at > clock_timestamp() - interval '10 minutes'))",
        )
        .bind(id)
        .bind(step)
        .bind(sealed)
        .execute(&self.pool)
        .await
        .map_err(anyhow::Error::from)?;
        if consumed.rows_affected() == 0 {
            warn!(event = "totp_replay_or_stale", user_id = %id, "second factor rejected");
            return Err(ServiceError::InvalidCredentials);
        }
        info!(event = "totp_verified", user_id = %id, "second factor accepted");
        Ok(())
    }
}

fn seal(key: &aead::LessSafeKey, id: Uuid, seed: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; 12];
    OsRng.fill_bytes(&mut nonce);
    let mut ciphertext = seed.to_vec();
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(id.as_bytes()),
        &mut ciphertext,
    )
    .map_err(|_| anyhow!("cannot encrypt factor"))?;
    Ok([nonce.as_slice(), &ciphertext].concat())
}

fn open(key: &aead::LessSafeKey, id: Uuid, sealed: &[u8]) -> Result<Vec<u8>> {
    ensure!(sealed.len() == 48, "invalid factor length");
    let (nonce, ciphertext) = sealed.split_at(12);
    let mut ciphertext = ciphertext.to_vec();
    let seed = key
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(nonce).expect("12-byte nonce"),
            aead::Aad::from(id.as_bytes()),
            &mut ciphertext,
        )
        .map_err(|_| anyhow!("cannot decrypt factor"))?;
    Ok(seed.to_vec())
}

fn matching_step(seed: &[u8], current: i64, code: &str) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, seed);
    let mut matched = None;
    for step in current - 1..=current + 1 {
        let digest = hmac::sign(&key, &step.to_be_bytes());
        let bytes = digest.as_ref();
        let offset = (bytes[19] & 0xf) as usize;
        let value = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
        let expected = format!("{:06}", value % 1_000_000);
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            matched = Some(step);
        }
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vectors_and_window() {
        let seed = b"12345678901234567890";
        for (timestamp, code) in [
            (59, "287082"),
            (1111111109, "081804"),
            (20000000000, "353130"),
        ] {
            let step = timestamp / 30;
            for shift in -1..=1 {
                assert_eq!(matching_step(seed, step + shift, code), Some(step));
            }
            assert_eq!(matching_step(seed, step + 2, code), None);
        }
        assert_eq!(matching_step(seed, 1, "94287082"), None);
    }

    #[test]
    fn encrypted_seeds_are_bound_to_their_owner() {
        let key =
            aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &[7; 32]).unwrap());
        let id = Uuid::new_v4();
        let mut sealed = seal(&key, id, &[1; 20]).unwrap();
        assert_eq!(open(&key, id, &sealed).unwrap(), [1; 20]);
        assert!(open(&key, Uuid::new_v4(), &sealed).is_err());
        sealed[12] ^= 1;
        assert!(open(&key, id, &sealed).is_err());
    }
}
