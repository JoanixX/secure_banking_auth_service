//! PostgreSQL serializes initial provisioning and planned key rotation.
//! Only the active key retains private material.
use anyhow::{anyhow, Result};
use data_encoding::BASE64URL_NOPAD;
use jsonwebtoken::{
    decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use rand::{rngs::OsRng, RngCore};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hmac,
};
use rsa::{pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts, RsaPrivateKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::domain::{oidc::Access, service_client::ServiceAccess};

pub struct Keys {
    pool: PgPool,
    wrapping: LessSafeKey,
}

impl Keys {
    pub fn new(pool: PgPool, root: &[u8; 32]) -> Self {
        let derived = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, root),
            b"oidc/rsa-wrapping/v1",
        );
        Self {
            pool,
            wrapping: LessSafeKey::new(
                UnboundKey::new(&AES_256_GCM, derived.as_ref()).expect("256 bit key"),
            ),
        }
    }

    async fn provision(&self, rotate: bool) -> Result<Uuid> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(71090211)")
            .execute(&mut *tx)
            .await?;
        if !rotate {
            if let Some(kid) =
                sqlx::query_scalar("SELECT kid FROM oidc_keys WHERE retire_at IS NULL")
                    .fetch_optional(&mut *tx)
                    .await?
            {
                tx.commit().await?;
                return Ok(kid);
            }
        }
        let key = tokio::task::spawn_blocking(|| RsaPrivateKey::new(&mut OsRng, 2048)).await??;
        let kid = Uuid::new_v4();
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        let mut sealed = key.to_pkcs1_der()?.as_bytes().to_vec();
        self.wrapping
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(kid.as_bytes()),
                &mut sealed,
            )
            .map_err(|_| anyhow!("key wrapping failed"))?;
        sealed.extend_from_slice(&nonce);
        sqlx::query("UPDATE oidc_keys SET sealed_key=NULL, retire_at=clock_timestamp()+interval '6 minutes' WHERE retire_at IS NULL")
            .execute(&mut *tx).await?;
        sqlx::query("INSERT INTO oidc_keys(kid,modulus,exponent,sealed_key) VALUES ($1,$2,$3,$4)")
            .bind(kid)
            .bind(BASE64URL_NOPAD.encode(&key.n().to_bytes_be()))
            .bind(BASE64URL_NOPAD.encode(&key.e().to_bytes_be()))
            .bind(sealed)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(kid)
    }

    pub async fn rotate(&self) -> Result<Uuid> {
        self.provision(true).await
    }

    pub async fn jwks(&self) -> Result<Value> {
        let query = sqlx::query_as::<_,(Uuid,String,String)>(
            "SELECT kid,modulus,exponent FROM oidc_keys WHERE retire_at IS NULL OR retire_at > clock_timestamp()");
        let mut keys = query.fetch_all(&self.pool).await?;
        if keys.is_empty() {
            self.provision(false).await?;
            keys = sqlx::query_as(
                "SELECT kid,modulus,exponent FROM oidc_keys WHERE retire_at IS NULL",
            )
            .fetch_all(&self.pool)
            .await?;
        }
        Ok(json!({"keys":keys.into_iter().map(|(kid,n,e)| json!({
            "kid":kid,"n":n,"e":e,"kty":"RSA","use":"sig","alg":"RS256"
        })).collect::<Vec<_>>()}))
    }

    async fn signer(&self) -> Result<(Uuid, EncodingKey)> {
        let query = "SELECT kid,sealed_key FROM oidc_keys WHERE retire_at IS NULL";
        let (kid, mut sealed): (Uuid, Vec<u8>) =
            match sqlx::query_as(query).fetch_optional(&self.pool).await? {
                Some(row) => row,
                None => {
                    self.provision(false).await?;
                    sqlx::query_as(query).fetch_one(&self.pool).await?
                }
            };
        let split = sealed
            .len()
            .checked_sub(12)
            .ok_or_else(|| anyhow!("invalid key"))?;
        let (body, nonce) = sealed.split_at_mut(split);
        let der = self
            .wrapping
            .open_in_place(
                Nonce::assume_unique_for_key(nonce.try_into()?),
                Aad::from(kid.as_bytes()),
                body,
            )
            .map_err(|_| anyhow!("invalid signing key"))?;
        let key = EncodingKey::from_rsa_der(der);
        body.fill(0);
        Ok((kid, key))
    }

    pub async fn issue(&self, mut claims: Access) -> Result<Value> {
        let (kid, key) = self.signer().await?;
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());
        header.typ = Some("at+jwt".into());
        let nonce = claims.grant.nonce.take();
        let token = encode(&header, &claims, &key)?;
        let mut result = json!({"access_token":token,"token_type":"Bearer",
            "expires_in":claims.exp - claims.iat,"scope":claims.grant.scope});
        if let Some(nonce) = nonce {
            let amr = if claims.grant.role.requires_mfa() {
                vec!["pwd", "otp"]
            } else {
                vec!["pwd"]
            };
            header.typ = Some("JWT".into());
            result["id_token"] = json!(encode(
                &header,
                &json!({
                    "iss":claims.iss,"aud":claims.client_id,"sub":claims.grant.sub,
                    "iat":claims.iat,"exp":claims.exp,"auth_time":claims.grant.auth_time,
                    "nonce":nonce,"amr":amr,"sid":claims.sid,
                    "at_hash":BASE64URL_NOPAD.encode(&Sha256::digest(token.as_bytes())[..16])
                }),
                &key
            )?);
        }
        Ok(result)
    }

    pub(crate) async fn sign_service(&self, claims: &ServiceAccess) -> Result<String> {
        let (kid, key) = self.signer().await?;
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());
        header.typ = Some("at+jwt".into());
        Ok(encode(&header, claims, &key)?)
    }

    pub(crate) async fn verify_service(
        &self,
        token: &str,
        issuer: &str,
        audience: &str,
    ) -> Result<Option<ServiceAccess>> {
        self.decode_access(token, issuer, Some(audience)).await
    }

    pub(crate) async fn verify(&self, token: &str, issuer: &str) -> Result<Option<Access>> {
        self.decode_access(token, issuer, None).await
    }

    async fn decode_access<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        issuer: &str,
        audience: Option<&str>,
    ) -> Result<Option<T>> {
        let Ok(header) = decode_header(token) else {
            return Ok(None);
        };
        if header.alg != Algorithm::RS256 || header.typ.as_deref() != Some("at+jwt") {
            return Ok(None);
        }
        let Some(kid) = header.kid.and_then(|s| Uuid::parse_str(&s).ok()) else {
            return Ok(None);
        };
        let Some((n,e)) = sqlx::query_as::<_,(String,String)>(
            "SELECT modulus,exponent FROM oidc_keys WHERE kid=$1 AND (retire_at IS NULL OR retire_at>clock_timestamp())")
            .bind(kid).fetch_optional(&self.pool).await? else {return Ok(None)};
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[issuer]);
        validation.leeway = 0;
        if let Some(expected) = audience {
            validation.set_audience(&[expected]);
        } else {
            // Delegated resources derive the expected audience from the
            // live registration after verifying the signed client ID.
            validation.validate_aud = false;
        }
        Ok(decode::<T>(
            token,
            &DecodingKey::from_rsa_components(&n, &e)?,
            &validation,
        )
        .ok()
        .map(|data| data.claims))
    }
}
