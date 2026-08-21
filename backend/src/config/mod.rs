use serde::Deserialize;
use config::{Config as ConfigLoader, File, Environment};
use anyhow::Result;

// definimos la estructura de configuración.
// esto mapea las variables de entorno o el archivo de config a un struct de rust seguro.
#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub port: u16,
    pub database_url: String,
    pub redis_url: String,
    pub jwt_secret: String,
    pub jwt_expiration_minutes: i64,
    pub refresh_token_expiration_days: i64,
}

impl Config {
    pub fn load() -> Result<Self> {
        // construimos el loader.
        // lee primero 'default.toml', luego variables de entorno que empiecen con 'AUTH_'.
        let loader = ConfigLoader::builder()
            .set_default("port", 3000)?
            // access token corto: si se filtra, la ventana de daño es de 15 minutos.
            .set_default("jwt_expiration_minutes", 15)?
            // refresh token largo, pero rotado en cada uso.
            .set_default("refresh_token_expiration_days", 7)?
            // busca archivos de config si existen
            .add_source(File::with_name("config/default").required(false))
            // sobreescribe con variables de entorno (ej: AUTH_DATABASE_URL)
            .add_source(Environment::with_prefix("AUTH"))
            .build()?;

        // intentamos deserializar. si falta algo crítico, falla aquí.
        let config = loader.try_deserialize()?;
        Ok(config)
    }
}
