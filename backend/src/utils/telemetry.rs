use tracing::subscriber::set_global_default;
use tracing::Subscriber;
use tracing_bunyan_formatter::{BunyanFormattingLayer, JsonStorageLayer};
use tracing_log::LogTracer;
use tracing_subscriber::{layer::SubscriberExt, EnvFilter, Registry};
use tracing_subscriber::fmt::MakeWriter;

/// inicializamos el sistema de telemetría con formato json (bunyan).
/// esto es el estándar en google/netflix para poder procesar logs fácilmente.
pub fn get_subscriber<Sink>(
    name: String,
    env_filter: String,
    sink: Sink,
) -> impl Subscriber + Send + Sync 
where
    Sink: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    // leemos el nivel de log de la env var RUST_LOG o usamos el default.
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(env_filter));
        
    // capa para formatear a json.
    let formatting_layer = BunyanFormattingLayer::new(
        name,
        sink
    );
    
    // combinamos todo en el registry.
    Registry::default()
        .with(env_filter)
        .with(JsonStorageLayer)
        .with(formatting_layer)
}

/// registra el subscriber globalmente. solo se puede llamar una vez.
pub fn init_subscriber(subscriber: impl Subscriber + Send + Sync) {
    // capturamos logs de otras librerías que usen la crate 'log'.
    LogTracer::init().expect("falló al setear el logger");
    
    // ponemos nuestro subscriber como el jefe global.
    set_global_default(subscriber).expect("falló al setear el subscriber");
}
