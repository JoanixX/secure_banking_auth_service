use std::io::{self, IsTerminal};
use std::net::SocketAddr;

use anyhow::Result;
use tracing::info;

use secure_auth_service::{
    api::routes::build_router, bootstrap_admin, build_state, config::Config, infra, utils,
};

#[tokio::main]
async fn main() -> Result<()> {
    let subscriber = utils::telemetry::get_subscriber(
        "secure_auth_service".into(),
        "info".into(),
        std::io::stdout,
    );
    utils::telemetry::init_subscriber(subscriber);

    let config = Config::load()?;

    let pool = infra::db::connect(&config.database_url, config.database_max_connections).await?;
    if let Some(command) = std::env::args().nth(1) {
        anyhow::ensure!(
            command == "enroll-mfa" && std::env::args().len() == 2,
            "usage: secure_auth_service [enroll-mfa]"
        );
        anyhow::ensure!(
            io::stdin().is_terminal() && io::stdout().is_terminal(),
            "enrollment requires a private terminal"
        );
        eprintln!("Verified administrator email:");
        let mut email = String::new();
        io::stdin().read_line(&mut email)?;
        let store = infra::security::totp::TotpStore::new(pool, &config.mfa_key);
        let seed = store.provision(&email).await?;
        println!("Authenticator setup key (SHA1, 6 digits, 30 seconds): {seed}");
        eprintln!("Sign in within ten minutes to confirm setup. Keep this key private.");
        return Ok(());
    }

    // Migrations run before the listener binds, so the process is either
    // serving against the schema it expects or not serving at all.
    infra::db::run_migrations(&pool).await?;
    info!("database ready");

    let redis = infra::cache::connect(&config.redis_url)?;
    // Revocation is checked on every authenticated request. A service that
    // started without Redis would answer requests while silently accepting
    // revoked tokens, so reachability is proven up front.
    infra::cache::ping(&redis).await?;
    info!("revocation store ready");

    let state = build_state(config.clone(), pool, redis);
    bootstrap_admin(&state, &config).await?;

    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(%addr, "listening");

    axum::serve(
        listener,
        build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}
