//! Discoverable credentials for the first-party portal. An unsigned user
//! handle only selects a candidate key. Authentication requires its signature.
use std::{net::IpAddr, time::Duration};

use chrono::{DateTime, Utc};
use data_encoding::BASE64URL_NOPAD;
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{types::Json, PgConnection};
use uuid::Uuid;
use webauthn_rs::prelude::{DiscoverableAuthentication, Passkey, PublicKeyCredential};

use super::{Passkeys, LIFETIME};
use crate::{
    core::error::{ServiceError, ServiceResult},
    domain::oidc::digest,
};

const ADMIT: &str = r#"
local function reserve(key, limit)
    local count = redis.call('INCR', key)
    if count == 1 then redis.call('EXPIRE', key, 60) end
    if count > limit then return math.max(1, redis.call('TTL', key)) end
    return 0
end
local wait = reserve(KEYS[1], 30)
if wait > 0 then return wait end
return reserve(KEYS[2], 600)
"#;

#[derive(Serialize, Deserialize)]
struct PendingAssertion {
    state: DiscoverableAuthentication,
    expires: DateTime<Utc>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientContext {
    origin: String,
    #[serde(default)]
    cross_origin: bool,
    top_origin: Option<String>,
}

/// Single-use proof. The previous record is compared again in the same
/// transaction as the authorized operation, including for zero counters.
pub(crate) struct VerifiedAssertion {
    user: Uuid,
    key: Uuid,
    transaction: Uuid,
    expires: DateTime<Utc>,
    previous: Value,
    updated: Passkey,
}

pub(super) enum Ceremony<'a> {
    Login(&'a str),
    RevokeSessions(super::Owner, Uuid),
}

impl Passkeys {
    fn assertion_key(&self, purpose: Ceremony<'_>, transaction: Uuid) -> String {
        let origin = digest(&self.origin);
        match purpose {
            Ceremony::Login(binding) => format!(
                "passkey:login:v1:{origin}:{}:{transaction}",
                digest(binding)
            ),
            Ceremony::RevokeSessions(actor, target) => format!(
                "passkey:revoke-sessions:v1:{origin}:{}:{}:{}:{}:{target}:{transaction}",
                actor.user,
                actor.session,
                actor.role.as_str(),
                actor.epoch
            ),
        }
    }

    pub(crate) async fn begin_login(
        &self,
        binding: &str,
        peer: IpAddr,
        secret: &str,
    ) -> ServiceResult<Value> {
        self.begin_assertion(Ceremony::Login(binding), peer, secret)
            .await
    }

    pub(super) async fn begin_assertion(
        &self,
        purpose: Ceremony<'_>,
        peer: IpAddr,
        secret: &str,
    ) -> ServiceResult<Value> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let tag = hmac::sign(
            &key,
            format!("passkey-start:{}", peer.to_canonical()).as_bytes(),
        );
        let transaction = Uuid::new_v4();
        let (challenge, state) = self
            .verifier
            .start_discoverable_authentication()
            .map_err(|_| ServiceError::LoginUnavailable)?;
        let pending = PendingAssertion {
            state,
            expires: Utc::now() + chrono::Duration::seconds(LIFETIME as i64),
        };
        let serialized =
            serde_json::to_vec(&pending).map_err(|_| ServiceError::LoginUnavailable)?;
        let wait = tokio::time::timeout(Duration::from_secs(2), async {
            let mut conn = self.cache.get_multiplexed_async_connection().await?;
            let wait: u64 = redis::Script::new(ADMIT)
                .key(format!("passkey:peer:{}", hex::encode(tag)))
                .key(format!("passkey:starts:{}", digest(&self.origin)))
                .invoke_async(&mut conn)
                .await?;
            if wait == 0 {
                redis::cmd("SETEX")
                    .arg(self.assertion_key(purpose, transaction))
                    .arg(LIFETIME)
                    .arg(serialized)
                    .query_async::<()>(&mut conn)
                    .await?;
            }
            Ok::<_, redis::RedisError>(wait)
        })
        .await
        .map_err(|_| ServiceError::LoginUnavailable)?
        .map_err(|_| ServiceError::LoginUnavailable)?;
        if wait > 0 {
            return Err(ServiceError::LoginThrottled(wait));
        }
        // The portal requests an explicit device picker on a button click.
        Ok(json!({"transaction":transaction, "publicKey":challenge.public_key}))
    }

    pub(crate) async fn verify_login(
        &self,
        binding: &str,
        transaction: Uuid,
        response: Value,
    ) -> ServiceResult<VerifiedAssertion> {
        self.verify_assertion(Ceremony::Login(binding), transaction, response)
            .await
    }

    pub(super) async fn verify_assertion(
        &self,
        purpose: Ceremony<'_>,
        transaction: Uuid,
        response: Value,
    ) -> ServiceResult<VerifiedAssertion> {
        let raw: Option<Vec<u8>> = tokio::time::timeout(Duration::from_secs(2), async {
            let mut conn = self.cache.get_multiplexed_async_connection().await?;
            redis::cmd("GETDEL")
                .arg(self.assertion_key(purpose, transaction))
                .query_async(&mut conn)
                .await
        })
        .await
        .map_err(|_| ServiceError::LoginUnavailable)?
        .map_err(|_| ServiceError::LoginUnavailable)?;
        let pending: PendingAssertion =
            serde_json::from_slice(&raw.ok_or(ServiceError::InvalidCredentials)?)
                .map_err(|_| ServiceError::InvalidCredentials)?;
        let assertion: PublicKeyCredential =
            serde_json::from_value(response).map_err(|_| ServiceError::InvalidCredentials)?;
        let context: ClientContext = serde_json::from_slice(&assertion.response.client_data_json)
            .map_err(|_| ServiceError::InvalidCredentials)?;
        if pending.expires <= Utc::now()
            || context.cross_origin
            || context.top_origin.is_some()
            || context.origin != self.origin
            || assertion.type_ != "public-key"
            || !(1..=1023).contains(&assertion.raw_id.len())
            || assertion.id != BASE64URL_NOPAD.encode(&assertion.raw_id)
        {
            return Err(ServiceError::InvalidCredentials);
        }

        let (user, id) = self
            .verifier
            .identify_discoverable_authentication(&assertion)
            .map_err(|_| ServiceError::InvalidCredentials)?;
        let (key, previous): (Uuid, Value) = sqlx::query_as(
            "SELECT id,credential FROM passkeys WHERE credential_id=$1 AND user_id=$2
             AND rp_id=$3 AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(user)
        .bind(&self.rp_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| ServiceError::LoginUnavailable)?
        .ok_or(ServiceError::InvalidCredentials)?;
        let mut updated: Passkey =
            serde_json::from_value(previous.clone()).map_err(|_| ServiceError::LoginUnavailable)?;
        let result = self
            .verifier
            .finish_discoverable_authentication_v2(&assertion, pending.state, &updated)
            .map_err(|_| ServiceError::InvalidCredentials)?;
        if !result.user_verified() || updated.update_credential(&result).is_none() {
            return Err(ServiceError::InvalidCredentials);
        }
        Ok(VerifiedAssertion {
            user,
            key,
            transaction,
            expires: pending.expires,
            previous,
            updated,
        })
    }
}

impl VerifiedAssertion {
    pub(crate) fn user(&self) -> Uuid {
        self.user
    }

    pub(super) async fn update_key(
        &self,
        conn: &mut PgConnection,
        user: Uuid,
    ) -> ServiceResult<()> {
        if self.user != user {
            return Err(ServiceError::InvalidCredentials);
        }
        let changed = sqlx::query(
            "UPDATE passkeys SET credential=$1
             WHERE id=$2 AND user_id=$3 AND credential=$4 AND revoked_at IS NULL
               AND credential_id=$5 AND $6>clock_timestamp()",
        )
        .bind(Json(&self.updated))
        .bind(self.key)
        .bind(user)
        .bind(&self.previous)
        .bind(self.updated.cred_id())
        .bind(self.expires)
        .execute(&mut *conn)
        .await
        .map_err(|_| ServiceError::LoginUnavailable)?;
        if changed.rows_affected() != 1 {
            return Err(ServiceError::InvalidCredentials);
        }
        Ok(())
    }

    pub(crate) async fn commit(
        self,
        conn: &mut PgConnection,
        user: Uuid,
        family: Uuid,
    ) -> ServiceResult<()> {
        self.update_key(conn, user).await?;
        let receipt = sqlx::query(
            "INSERT INTO passkey_sign_ins(transaction_id,passkey_id,family_id)
             VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
        )
        .bind(self.transaction)
        .bind(self.key)
        .bind(family)
        .execute(&mut *conn)
        .await
        .map_err(|_| ServiceError::LoginUnavailable)?;
        if receipt.rows_affected() != 1 {
            return Err(ServiceError::InvalidCredentials);
        }
        sqlx::query(
            "INSERT INTO security_audit(subject_id,actor_id,action,evidence_id)
             VALUES($1,$1,'passkey.signed_in',$2)",
        )
        .bind(user)
        .bind(self.key)
        .execute(conn)
        .await
        .map_err(|_| ServiceError::LoginUnavailable)?;
        Ok(())
    }
}
