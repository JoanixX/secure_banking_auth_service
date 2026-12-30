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
    let command = std::env::args().nth(1);
    let showcase = command.as_deref() == Some("showcase");
    if command.is_some() && !showcase {
        anyhow::ensure!(
            command.as_deref() == Some("enroll-mfa") && std::env::args().len() == 2,
            "usage: secure_auth_service [enroll-mfa|showcase]"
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

    infra::repo::refresh_token_repo::PgRefreshTokenRepository::new(pool.clone())
        .start_denial_cleanup();
    infra::cache::revocation::RedisRevocationStore::new(redis.clone(), pool.clone()).start();
    let state = build_state(config.clone(), pool.clone(), redis);
    let router = if showcase {
        anyhow::ensure!(
            config.bootstrap_admin_email.is_none(),
            "showcase does not accept bootstrap credentials"
        );
        secure_auth_service::showcase::router(state, pool)
    } else {
        infra::incident_worker::start(pool, std::env::var("AUTH_TEST_MAILBOX").ok())?;
        bootstrap_admin(&state, &config).await?;
        build_router(state)
    };

    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(%addr, "listening");

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}
