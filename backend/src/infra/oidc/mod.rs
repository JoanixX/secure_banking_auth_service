//! Durable client policy and transient, single-use browser grants.
mod keys;
mod refresh;
pub(crate) mod services;

use anyhow::Result;
use redis::AsyncCommands;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::domain::oidc::{digest, random_token, valid_scopes, Authorization, Grant, LIFETIME};
use keys::Keys;

pub struct Provider {
    pool: PgPool,
    cache: redis::Client,
    pub keys: Keys,
}

#[derive(sqlx::FromRow)]
pub struct Client {
    pub id: Uuid,
    pub application_id: Uuid,
    pub name: String,
    pub team_id: Option<Uuid>,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    secret_hash: Option<Vec<u8>>,
}

impl Client {
    pub fn allows(&self, scope: &str) -> bool {
        let requested: Vec<String> = scope.split(' ').map(String::from).collect();
        valid_scopes(&requested, self.team_id) && requested.iter().all(|s| self.scopes.contains(s))
    }

    pub fn accepts(&self, secret: Option<&str>) -> bool {
        match (&self.secret_hash, secret) {
            (Some(expected), Some(value)) => bool::from(expected.ct_eq(&Sha256::digest(value))),
            (None, None) => true,
            _ => false,
        }
    }

    // Incorrect bindings cannot consume or revoke another transaction.
    pub fn session(&self, code: &str, challenge: &str) -> String {
        digest(&format!("{}:{code}:{challenge}", self.id))
    }
}

impl Provider {
    pub fn new(pool: PgPool, cache: redis::Client, root: &[u8; 32]) -> Self {
        Self {
            keys: Keys::new(pool.clone(), root),
            pool,
            cache,
        }
    }

    pub async fn register(
        &self,
        actor: Uuid,
        app: Uuid,
        team: Option<Uuid>,
        redirect: &str,
        scopes: &[String],
        secret: Option<&str>,
    ) -> Result<Option<Uuid>> {
        let id = Uuid::new_v4();
        let inserted = sqlx::query("INSERT INTO oauth_clients
            (id,application_id,team_id,redirect_uri,scopes,secret_hash,created_by)
            SELECT $1,id,$3,$4,$5,$6,$7 FROM applications WHERE id=$2
            AND ($3::uuid IS NULL OR EXISTS(SELECT 1 FROM teams WHERE id=$3 AND application_id=$2))")
            .bind(id).bind(app).bind(team).bind(redirect).bind(scopes)
            .bind(secret.map(|s|Sha256::digest(s).to_vec())).bind(actor)
            .execute(&self.pool).await?;
        Ok((inserted.rows_affected() == 1).then_some(id))
    }

    pub async fn disable(&self, app: Uuid, client: Uuid) -> Result<bool> {
        Ok(sqlx::query(
            "UPDATE oauth_clients SET disabled_at=clock_timestamp()
            WHERE application_id=$1 AND id=$2 AND disabled_at IS NULL",
        )
        .bind(app)
        .bind(client)
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1)
    }

    pub async fn client(&self, id: Uuid) -> Result<Option<Client>> {
        Ok(sqlx::query_as(
            "SELECT c.id,c.application_id,a.name,c.team_id,c.redirect_uri,c.scopes,c.secret_hash
            FROM oauth_clients c JOIN applications a ON a.id=c.application_id
            WHERE c.id=$1 AND c.disabled_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn email(&self, grant: &Grant) -> Result<Option<String>> {
        Ok(sqlx::query_scalar(
            "SELECT email FROM users WHERE id=$1 AND role=$2 AND is_active
            AND NOT incident_blocked AND security_epoch=$3 AND token_version=$4",
        )
        .bind(grant.sub)
        .bind(grant.role.as_str())
        .bind(grant.security_epoch)
        .bind(grant.ver)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn begin(&self, request: &Authorization) -> Result<Option<(String, String)>> {
        let mut redis = self.cache.get_multiplexed_async_connection().await?;
        let admitted: bool = redis::Script::new(
            "
            for i,key in ipairs(KEYS) do
                local count = redis.call('INCR',key)
                if count == 1 then redis.call('EXPIRE',key,60) end
                if count > tonumber(ARGV[i]) then return 0 end
            end
            return 1",
        )
        .key(format!("oidc:budget:{}", request.client_id))
        .key("oidc:budget:all")
        .arg(120)
        .arg(600)
        .invoke_async(&mut redis)
        .await?;
        if !admitted {
            return Ok(None);
        }
        let cookie = random_token();
        let csrf = random_token();
        let key = digest(&format!("{cookie}:{csrf}"));
        redis
            .set_ex::<_, _, ()>(
                format!("oidc:pending:{key}"),
                serde_json::to_string(request)?,
                300,
            )
            .await?;
        Ok(Some((cookie, csrf)))
    }

    pub async fn take(&self, cookie: &str, csrf: &str) -> Result<Option<Authorization>> {
        let key = digest(&format!("{cookie}:{csrf}"));
        let mut redis = self.cache.get_multiplexed_async_connection().await?;
        let data: Option<String> = redis::cmd("GETDEL")
            .arg(format!("oidc:pending:{key}"))
            .query_async(&mut redis)
            .await?;
        Ok(data.map(|s| serde_json::from_str(&s)).transpose()?)
    }

    pub async fn authorize(
        &self,
        client: &Client,
        challenge: &str,
        grant: &Grant,
    ) -> Result<String> {
        let code = random_token();
        let sid = client.session(&code, challenge);
        let mut redis = self.cache.get_multiplexed_async_connection().await?;
        redis
            .set_ex::<_, _, ()>(
                format!("oidc:code:{sid}"),
                serde_json::to_string(grant)?,
                60,
            )
            .await?;
        Ok(code)
    }

    pub async fn redeem(&self, sid: &str) -> Result<Option<Grant>> {
        // A second exchange with all bindings intact cancels the winning
        // session. Never turn a network retry into another token issuance.
        let mut redis = self.cache.get_multiplexed_async_connection().await?;
        let (data, replay): (Option<String>, bool) = redis::Script::new(
            "
            local grant = redis.call('GETDEL',KEYS[1])
            if not grant then return {false,redis.call('DEL',KEYS[2])} end
            redis.call('SET',KEYS[2],1,'EX',ARGV[1])
            return {grant,0}",
        )
        .key(format!("oidc:code:{sid}"))
        .key(format!("oidc:live:{sid}"))
        .arg(LIFETIME)
        .invoke_async(&mut redis)
        .await?;
        if replay {
            sqlx::query("UPDATE oauth_sessions SET revoked_reason='code_replay' WHERE sid=$1 AND revoked_reason IS NULL")
                .bind(sid).execute(&self.pool).await?;
            tracing::warn!(event = "oauth_code_replay", "Delegated session revoked");
        }
        Ok(data.map(|s| serde_json::from_str(&s)).transpose()?)
    }

    pub async fn live(&self, sid: &str) -> Result<bool> {
        let mut redis = self.cache.get_multiplexed_async_connection().await?;
        Ok(redis.exists(format!("oidc:live:{sid}")).await?)
    }
}
