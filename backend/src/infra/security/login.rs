//! Shared sign-in budgets. The transport supplies the socket peer, never a
//! client-controlled forwarding header.
use std::{net::IpAddr, time::Duration};

use async_trait::async_trait;
use ring::hmac;
use tracing::warn;
use uuid::Uuid;

use super::totp::TotpStore;
use crate::core::error::{ServiceError, ServiceResult};
use crate::core::ports::LoginProtection;

// Count attempts, including successful ones, so concurrent guesses cannot
// pass a check before failures are recorded. A blocked peer cannot consume
// budgets for more accounts. A blocked account still spends peer capacity.
const ADMIT: &str = r#"
local function reserve(key, limit)
    local count = redis.call('INCR', key)
    if count == 1 then redis.call('EXPIRE', key, 60) end
    if count > limit then
        return math.max(1, redis.call('TTL', key)), count
    end
    return 0, count
end
local wait, peers = reserve(KEYS[1], 30)
if wait > 0 then return {wait, peers, 0} end
local retry, accounts = reserve(KEYS[2], 5)
return {retry, peers, accounts}
"#;

pub struct LoginGuard {
    redis: redis::Client,
    pseudonym_key: hmac::Key,
    totp: TotpStore,
}

impl LoginGuard {
    pub fn new(redis: redis::Client, secret: &str, totp: TotpStore) -> Self {
        let root = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let derived = hmac::sign(&root, b"login-rate-limit/v1");
        Self {
            redis,
            pseudonym_key: hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref()),
            totp,
        }
    }

    fn key(&self, kind: &str, value: &str) -> String {
        let tag = hmac::sign(&self.pseudonym_key, format!("{kind}:{value}").as_bytes());
        format!("login:{kind}:{}", hex::encode(tag.as_ref()))
    }
}

#[async_trait]
impl LoginProtection for LoginGuard {
    async fn admit(&self, email: &str, peer: IpAddr) -> ServiceResult<()> {
        let source = self.key("peer", &peer.to_canonical().to_string());
        let account = self.key("account", email);
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            let mut conn = self.redis.get_multiplexed_async_connection().await?;
            redis::Script::new(ADMIT)
                .key(&source)
                .key(&account)
                .invoke_async::<(u64, u64, u64)>(&mut conn)
                .await
        })
        .await;
        let Ok(Ok((wait, peers, accounts))) = result else {
            warn!(event = "login_limit_unavailable", "sign-in blocked");
            return Err(ServiceError::LoginUnavailable);
        };
        if peers == 31 {
            warn!(event = "login_source_burst", %source, "peer sign-in limit reached");
        } else if accounts == 6 {
            warn!(event = "login_account_burst", %source, %account, "account sign-in limit reached");
        }
        if wait > 0 {
            return Err(ServiceError::LoginThrottled(wait));
        }
        Ok(())
    }

    async fn verify_totp(&self, id: Uuid, code: &str) -> ServiceResult<()> {
        self.totp.verify(id, code).await
    }
}
