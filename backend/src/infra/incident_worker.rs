//! Timers and an at-least-once test mailbox. No user email address is used.
use std::time::Duration;

use anyhow::Result;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use sqlx::PgPool;
use tracing::warn;
use uuid::Uuid;

use crate::infra::repo::incident_repo::PgIncidents;

pub fn start(pool: PgPool, mailbox: Option<String>) -> Result<()> {
    let transport = match mailbox.as_deref() {
        None | Some("") => None,
        Some(host @ ("mailpit" | "127.0.0.1")) => Some(
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
                .port(1025)
                .timeout(Some(Duration::from_secs(3)))
                .build(),
        ),
        _ => anyhow::bail!("AUTH_TEST_MAILBOX must be mailpit or 127.0.0.1"),
    };
    let cases = PgIncidents(pool.clone());
    tokio::spawn(async move {
        loop {
            if cases.advance_due().await.is_err() {
                warn!("incident timer failed");
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    if let Some(sink) = transport {
        tokio::spawn(async move {
            loop {
                match deliver(&pool, &sink).await {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(_) => warn!("incident mail delivery deferred"),
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }
    Ok(())
}

pub async fn deliver(pool: &PgPool, sink: &AsyncSmtpTransport<Tokio1Executor>) -> Result<bool> {
    // Lease one item. A crashed worker loses its lease, never the intent.
    let item: Option<(i64, Uuid, String, String)> = sqlx::query_as(
        "UPDATE incident_outbox SET attempts=attempts+1,
         next_attempt=now()+make_interval(secs=>least(3600,30*power(2,least(7,attempts))))
         WHERE id=(SELECT id FROM incident_outbox WHERE sent_at IS NULL AND next_attempt<=now()
            ORDER BY (kind='manager_review') DESC,id LIMIT 1 FOR UPDATE SKIP LOCKED)
         RETURNING id,incident_id,kind,recipient",
    )
    .fetch_optional(pool)
    .await?;
    let Some((id, case, kind, recipient)) = item else {
        return Ok(false);
    };
    let subject = match kind.as_str() {
        "manager_review" => "Priority review requested",
        "vote_requested" => "Review the team suspension request",
        "suspended" => "Access temporarily suspended",
        "recovered" => "Access restored",
        "expired" => "Voting window expired",
        _ => "Security review requested",
    };
    let message = Message::builder()
        .from("Security <alerts@demo.invalid>".parse()?)
        .to(format!("{recipient}@demo.invalid").parse()?)
        .message_id(Some(format!("<{case}.{id}@demo.invalid>")))
        .subject(subject)
        .body(format!("Case {case}. Sign in through your usual trusted channel for review or contact security."))?;
    tokio::time::timeout(Duration::from_secs(5), sink.send(message)).await??;
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE incident_outbox SET sent_at=now() WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO security_audit(incident_id,subject_id,action)
        SELECT id,subject_id,'delivered.' || $2::text FROM incidents WHERE id=$1",
    )
    .bind(case)
    .bind(id.to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}
