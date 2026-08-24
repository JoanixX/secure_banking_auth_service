pub mod revocation;

use anyhow::{Context, Result};
use redis::Client;

/// Build a Redis client.
///
/// `Client::open` only parses the URL, so a healthy return here does not prove
/// the server is reachable. [`ping`] does.
pub fn connect(url: &str) -> Result<Client> {
    Client::open(url).context("invalid Redis URL")
}

/// Confirm Redis answers before the service starts serving.
///
/// Revocation checks run on every authenticated request, so a service that
/// booted with an unreachable Redis would be one that accepts revoked tokens.
/// Failing at startup is the honest outcome.
pub async fn ping(client: &Client) -> Result<()> {
    let mut conn = client
        .get_multiplexed_async_connection()
        .await
        .context("failed to connect to Redis")?;

    let _: String = redis::cmd("PING")
        .query_async(&mut conn)
        .await
        .context("Redis did not answer PING")?;

    Ok(())
}
