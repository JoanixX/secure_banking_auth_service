use redis::Client;
use anyhow::Result;

// helper para conectar a redis.
pub async fn connect(url: &str) -> Result<Client> {
    let client = Client::open(url)
        .map_err(|e| anyhow::anyhow!("url de redis inválida: {}", e))?;
        
    Ok(client)
}
