use sqlx::postgres::{PgPoolOptions, PgPool};
use anyhow::Result;

// helper para conectar a postgres.
pub async fn connect(url: &str) -> Result<PgPool> {
    // configuramos el pool. max_connections debería venir de config, 
    // pero para este ejemplo lo dejamos en 5.
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(url)
        .await
        .map_err(|e| anyhow::anyhow!("falló conexión a postgres: {}", e))?;

    Ok(pool)
}
