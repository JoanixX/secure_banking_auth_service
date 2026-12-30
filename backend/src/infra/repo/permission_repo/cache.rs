//! A Redis value is usable only for the exact version read from PostgreSQL.
//! Authenticate the role and version with the payload to reject copied keys.
use std::{collections::HashSet, time::Duration};

use redis::AsyncCommands;
use ring::hmac;
use tokio::time::timeout;
use uuid::Uuid;

use crate::domain::{permission::Permission, user::UserRole};

const CACHE_TIMEOUT: Duration = Duration::from_millis(200);

pub(super) struct PolicyCache {
    client: redis::Client,
    ttl: u64,
    key: hmac::Key,
}

impl PolicyCache {
    pub(super) fn new(client: redis::Client, ttl: u64, root: &[u8; 32]) -> Self {
        let root = hmac::Key::new(hmac::HMAC_SHA256, root);
        let derived = hmac::sign(&root, b"rbac/permission-cache/v1");
        Self {
            client,
            ttl,
            key: hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref()),
        }
    }

    fn name(role: UserRole, version: Uuid) -> String {
        format!("perms:v2:{}:{version}", role.as_str())
    }

    pub(super) async fn get(&self, role: UserRole, version: Uuid) -> Option<HashSet<Permission>> {
        if self.ttl == 0 {
            return None;
        }
        let bytes = timeout(CACHE_TIMEOUT, async {
            let mut conn = self.client.get_multiplexed_async_connection().await?;
            conn.get::<_, Option<Vec<u8>>>(Self::name(role, version))
                .await
        })
        .await
        .ok()?
        .ok()??;
        let (tag, payload) =
            bytes.split_at_checked(hmac::HMAC_SHA256.digest_algorithm().output_len())?;
        hmac::verify(&self.key, payload, tag).ok()?;
        let (cached_role, cached_version, grants): (UserRole, Uuid, HashSet<Permission>) =
            serde_json::from_slice(payload).ok()?;
        (cached_role == role && cached_version == version).then_some(grants)
    }

    pub(super) async fn put(&self, role: UserRole, version: Uuid, grants: &HashSet<Permission>) {
        if self.ttl == 0 {
            return;
        }
        let Ok(payload) = serde_json::to_vec(&(role, version, grants)) else {
            return;
        };
        let tag = hmac::sign(&self.key, &payload);
        let bytes = [tag.as_ref(), payload.as_slice()].concat();
        let write = timeout(CACHE_TIMEOUT, async {
            let mut conn = self.client.get_multiplexed_async_connection().await?;
            conn.set_ex::<_, _, ()>(Self::name(role, version), bytes, self.ttl)
                .await
        })
        .await;
        if !matches!(write, Ok(Ok(()))) {
            tracing::warn!(role = role.as_str(), "Role cache fill deferred");
        }
    }
}
