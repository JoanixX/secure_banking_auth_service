use std::net::SocketAddr;
use tracing::info;

// aquí importamos los módulos. fíjate que 'mod' declara que existe una carpeta o archivo.
mod api;
mod config;
mod core;
mod domain;
mod infra;
mod utils;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 1. inicializamos el sistema de telemetría profesional (logs en json).
    let subscriber = utils::telemetry::get_subscriber(
        "secure_auth_service".into(),
        "info".into(),
        std::io::stdout,
    );
    utils::telemetry::init_subscriber(subscriber);

    info!("iniciando el servicio de autenticación...");

    // 2. cargamos la configuración.
    // si falla aquí, mejor que paniquee ahora y no a mitad de una request.
    let config = config::Config::load()?;
    
    // 3. conectamos a la base de datos (postgres).
    // usamos un pool de conexiones para manejar concurrencia eficientemente.
    let db_pool = infra::db::connect(&config.database_url).await?;
    info!("conexión a base de datos establecida.");

    // 4. conectamos a redis.
    // esto lo vamos a usar para refresh tokens y blacklist.
    let redis_client = infra::cache::connect(&config.redis_url).await?;
    info!("conexión a redis establecida.");

    // 5. configuramos el enrutador (las rutas de la api).
    // le pasamos el estado de la aplicación (db, redis, config) para que los handlers lo usen.
    let app = api::routes::configure_routes(db_pool, redis_client, config.clone());

    // 6. levantamos el servidor.
    // escuchamos en la dirección configurada o en el localhost por defecto.
    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    info!("escuchando en {}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}
