//! At-least-once propagation. No database lock spans Redis I/O.
use std::time::Duration;

use anyhow::Result;
use tokio::time::{sleep, Instant};
use tracing::{info, warn};
use uuid::Uuid;

use super::RedisRevocationStore;

#[derive(sqlx::FromRow)]
struct Delivery {
    user_id: Uuid,
    version: i64,
    attempts: i64,
}

impl RedisRevocationStore {
    /// Each replica may poll. The post-commit path uses the same lease
    /// protocol with a subject filter to prioritize its newest revision.
    pub fn start(self) {
        tokio::spawn(async move {
            let mut report = Instant::now();
            loop {
                if Instant::now() >= report {
                    if self.report().await.is_err() {
                        warn!("Revocation backlog measurement failed");
                    }
                    report = Instant::now() + Duration::from_secs(30);
                }
                match self.deliver_one(None).await {
                    Ok(true) => continue,
                    Ok(false) => (),
                    Err(_) => warn!("Revocation delivery deferred"),
                }
                sleep(Duration::from_millis(250)).await;
            }
        });
    }

    async fn report(&self) -> Result<()> {
        let (pending, oldest_ms): (i64, i64) = sqlx::query_as(
            "SELECT count(*), COALESCE(EXTRACT(EPOCH FROM
             clock_timestamp()-min(created_at))*1000,0)::bigint FROM revocation_outbox",
        )
        .fetch_one(&self.pool)
        .await?;
        info!(pending, oldest_ms, "Revocation backlog");
        Ok(())
    }

    pub(super) async fn deliver_one(&self, subject: Option<Uuid>) -> Result<bool> {
        // next_attempt doubles as a crash lease. attempts fences late
        // acknowledgements once another replica has reclaimed the work.
        let item = sqlx::query_as::<_, Delivery>(
            "WITH due AS (
                 SELECT user_id, version FROM revocation_outbox
                 WHERE next_attempt <= now() AND ($1::uuid IS NULL OR user_id=$1)
                 ORDER BY CASE WHEN $1 IS NOT NULL THEN version END DESC, next_attempt
                 LIMIT 1 FOR UPDATE SKIP LOCKED
             )
             UPDATE revocation_outbox o
             SET next_attempt=clock_timestamp()+interval '3 seconds', attempts=o.attempts+1
             FROM due WHERE (o.user_id,o.version)=(due.user_id,due.version)
             RETURNING o.user_id,o.version,o.attempts",
        )
        .bind(subject)
        .fetch_optional(&self.pool)
        .await?;
        let Some(item) = item else { return Ok(false) };
        let Delivery {
            user_id,
            version,
            attempts,
        } = item;

        if let Err(error) = self.publish(user_id, version).await {
            sqlx::query(
                "UPDATE revocation_outbox SET next_attempt=clock_timestamp()
                   + (power(2, LEAST(attempts-1,5)) + random()) * interval '1 second'
                 WHERE user_id=$1 AND version=$2 AND attempts=$3",
            )
            .bind(user_id)
            .bind(version)
            .bind(attempts)
            .execute(&self.pool)
            .await?;
            warn!(attempts, "Revocation retry scheduled");
            return Err(error.into());
        }
        let elapsed = sqlx::query_scalar::<_, i64>(
            "DELETE FROM revocation_outbox WHERE user_id=$1 AND version=$2 AND attempts=$3
             RETURNING (EXTRACT(EPOCH FROM clock_timestamp()-created_at)*1000)::bigint",
        )
        .bind(user_id)
        .bind(version)
        .bind(attempts)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(propagation_ms) = elapsed {
            info!(attempts, propagation_ms, "Revocation propagated");
        }
        Ok(true)
    }
}
