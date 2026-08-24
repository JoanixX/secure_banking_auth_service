use anyhow::{Context, Result};
use sqlx::postgres::{PgPool, PgPoolOptions};

/// Open a connection pool to Postgres.
pub async fn connect(url: &str, max_connections: u32) -> Result<PgPool> {
    PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(url)
        .await
        .context("failed to connect to Postgres")
}

/// Apply every migration in `migrations/` that has not run yet.
///
/// Running this at startup is what makes a single `docker compose up` produce a
/// working service: the schema the repositories expect is created before the
/// listener binds.
pub async fn run_migrations(pool: &PgPool) -> Result<()> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .context("failed to apply database migrations")
}
