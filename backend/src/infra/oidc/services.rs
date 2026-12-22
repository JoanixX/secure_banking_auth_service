//! Durable policy and credential lifecycle for machine identities.
use anyhow::Result;
use redis::AsyncCommands;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgConnection};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::Provider;
use crate::domain::service_client::{allows, ServiceAccess};

#[derive(FromRow, Serialize)]
pub(crate) struct Registration {
    pub client_id: Uuid,
    pub name: String,
    pub scopes: Vec<String>,
    pub credential_version: i64,
    pub disabled: bool,
}

#[derive(FromRow)]
pub(crate) struct Service {
    pub application_id: Uuid,
    pub scopes: Vec<String>,
    pub credential_version: i64,
    secret_hash: Vec<u8>,
}

impl Service {
    pub fn accepts(&self, secret: &str) -> bool {
        bool::from(self.secret_hash.ct_eq(&Sha256::digest(secret)))
    }
}

async fn record_change(db: &mut PgConnection, actor: Uuid, id: Uuid, action: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO service_client_audit(client_id, credential_version, actor_id, action)
                 SELECT id,credential_version,$2,$3 FROM service_clients WHERE id=$1",
    )
    .bind(id)
    .bind(actor)
    .bind(action)
    .execute(db)
    .await?;
    Ok(())
}

impl Provider {
    pub(crate) async fn register_service(
        &self,
        actor: Uuid,
        app: Uuid,
        name: &str,
        scopes: &[String],
        secret: &str,
    ) -> Result<Option<Uuid>> {
        let mut tx = self.pool.begin().await?;
        let id = sqlx::query_scalar(
            "INSERT INTO service_clients(application_id,name,scopes,secret_hash)
             SELECT id,$2,$3,$4 FROM applications WHERE id=$1
             ON CONFLICT (application_id,name) DO NOTHING RETURNING id",
        )
        .bind(app)
        .bind(name)
        .bind(scopes)
        .bind(Sha256::digest(secret).to_vec())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(id) = id else { return Ok(None) };
        record_change(&mut tx, actor, id, "registered").await?;
        tx.commit().await?;
        Ok(Some(id))
    }

    pub(crate) async fn services(&self, app: Uuid) -> Result<Vec<Registration>> {
        Ok(sqlx::query_as(
            "SELECT id AS client_id,name,scopes,credential_version,disabled_at IS NOT NULL AS disabled
             FROM service_clients WHERE application_id=$1 ORDER BY name")
            .bind(app).fetch_all(&self.pool).await?)
    }

    pub(crate) async fn rotate_service(
        &self,
        actor: Uuid,
        app: Uuid,
        id: Uuid,
        expected: i64,
        secret: &str,
    ) -> Result<Option<i64>> {
        let mut tx = self.pool.begin().await?;
        let version = sqlx::query_scalar(
            "UPDATE service_clients SET secret_hash=$4, credential_version=credential_version+1
             WHERE application_id=$1 AND id=$2 AND disabled_at IS NULL AND credential_version=$3
             RETURNING credential_version",
        )
        .bind(app)
        .bind(id)
        .bind(expected)
        .bind(Sha256::digest(secret).to_vec())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(version) = version else {
            return Ok(None);
        };
        record_change(&mut tx, actor, id, "rotated").await?;
        tx.commit().await?;
        Ok(Some(version))
    }

    pub(crate) async fn disable_service(&self, actor: Uuid, app: Uuid, id: Uuid) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query(
            "UPDATE service_clients SET secret_hash=NULL, disabled_at=clock_timestamp()
             WHERE application_id=$1 AND id=$2 AND disabled_at IS NULL",
        )
        .bind(app)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Ok(false);
        }
        record_change(&mut tx, actor, id, "disabled").await?;
        tx.commit().await?;
        Ok(true)
    }

    pub(crate) async fn service(&self, id: Uuid) -> Result<Option<Service>> {
        Ok(sqlx::query_as(
            "SELECT application_id,scopes,secret_hash,credential_version FROM service_clients
             WHERE id=$1 AND disabled_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    // Only allocate client buckets for registered IDs. The peer budget
    // uses the socket address, never an untrusted forwarding header.
    pub(crate) async fn service_budget(&self, bucket: &str, limit: u32) -> Result<bool> {
        let mut redis = self.cache.get_multiplexed_async_connection().await?;
        Ok(redis::Script::new(
            "
            local n = redis.call('INCR',KEYS[1])
            if n == 1 then redis.call('EXPIRE',KEYS[1],60) end
            return n <= tonumber(ARGV[1]) and 1 or 0",
        )
        .key(format!("oidc:service:budget:{bucket}"))
        .arg(limit)
        .invoke_async(&mut redis)
        .await?)
    }

    pub(crate) async fn activate_service_token(&self, claims: &ServiceAccess) -> Result<bool> {
        let mut redis = self.cache.get_multiplexed_async_connection().await?;
        redis
            .set_ex::<_, _, ()>(
                format!("oidc:service:live:{}", claims.jti),
                1_u8,
                (claims.exp - claims.iat) as u64,
            )
            .await?;
        // A rotation between authentication and signing invalidates the grant.
        let row = sqlx::query(
            "INSERT INTO service_client_audit(client_id,credential_version,action,jti,scope)
             SELECT id,credential_version,'issued',$3,$4 FROM service_clients
             WHERE id=$1 AND credential_version=$2 AND disabled_at IS NULL FOR SHARE",
        )
        .bind(claims.client_id)
        .bind(claims.credential_version)
        .bind(claims.jti)
        .bind(&claims.scope)
        .execute(&self.pool)
        .await?;
        Ok(row.rows_affected() == 1)
    }

    pub(crate) async fn revoke_service_token(&self, id: Uuid, jti: Uuid) -> Result<()> {
        sqlx::query(
            "INSERT INTO service_client_audit(client_id,credential_version,action,jti)
             SELECT client_id,credential_version,'revoked',jti FROM service_client_audit
             WHERE client_id=$1 AND jti=$2 AND action='issued'
             ON CONFLICT (jti,action) DO NOTHING",
        )
        .bind(id)
        .bind(jti)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub(crate) async fn service_active(&self, claims: &ServiceAccess, app: Uuid) -> Result<bool> {
        let mut redis = self.cache.get_multiplexed_async_connection().await?;
        let live: bool = redis
            .exists(format!("oidc:service:live:{}", claims.jti))
            .await?;
        if !live {
            return Ok(false);
        }
        let scopes = sqlx::query_scalar::<_,Vec<String>>(
            "SELECT c.scopes FROM service_clients c JOIN service_client_audit a ON a.client_id=c.id
             WHERE c.id=$1 AND c.application_id=$2 AND c.credential_version=$3
               AND c.disabled_at IS NULL AND a.jti=$4 AND a.action='issued'
               AND a.credential_version=c.credential_version AND a.scope=$5
               AND NOT EXISTS(SELECT 1 FROM service_client_audit WHERE jti=$4 AND action='revoked')")
            .bind(claims.client_id).bind(app).bind(claims.credential_version).bind(claims.jti)
            .bind(&claims.scope).fetch_optional(&self.pool).await?;
        Ok(scopes.is_some_and(|policy| allows(&policy, &claims.scope)))
    }

    pub(crate) async fn access_report(&self, app: Uuid) -> Result<Value> {
        let (teams, viewers, approvers): (i64, i64, i64) = sqlx::query_as(
            "SELECT count(DISTINCT t.id),count(*) FILTER (WHERE a.access_role='viewer'),
                    count(*) FILTER (WHERE a.access_role='approver')
             FROM teams t LEFT JOIN team_assignments a ON a.team_id=t.id WHERE t.application_id=$1",
        )
        .bind(app)
        .fetch_one(&self.pool)
        .await?;
        Ok(
            json!({"application_id":app,"teams":teams,"viewer_grants":viewers,"approver_grants":approvers}),
        )
    }

    pub(crate) async fn incident_report(&self, app: Uuid) -> Result<Value> {
        let (pending,voting,suspended):(i64,i64,i64)=sqlx::query_as(
            "SELECT count(*) FILTER (WHERE i.status='pending'),count(*) FILTER (WHERE i.status='voting'),
                    count(*) FILTER (WHERE i.status='suspended')
             FROM incidents i JOIN teams t ON t.id=i.team_id WHERE t.application_id=$1")
            .bind(app).fetch_one(&self.pool).await?;
        Ok(json!({"application_id":app,"pending":pending,"voting":voting,"suspended":suspended}))
    }
}
