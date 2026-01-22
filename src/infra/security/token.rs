use serde::{Serialize, Deserialize};
use jsonwebtoken::{encode, decode, Header, Validation, EncodingKey, DecodingKey, TokenData};
use chrono::{Utc, Duration};
use uuid::Uuid;
use anyhow::{Result, anyhow};
use crate::domain::user::UserRole;

// claims estándar de jwt más los nuestros personalizados.
#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,   // subject (user id)
    pub role: UserRole, // para autorización rápida sin ir a bbdd
    pub exp: usize,    // expiración
    pub iat: usize,    // issued at
    pub jti: String,   // unique identifier del token (para blacklist)
}

// estructura para devolver el par de tokens.
#[derive(Serialize)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
}

pub struct TokenService {
    secret: String,
    access_expiration_minutes: i64,
}

impl TokenService {
    pub fn new(secret: String, access_expiration_minutes: i64) -> Self {
        Self { secret, access_expiration_minutes }
    }

    pub fn generate_tokens(&self, user_id: Uuid, role: UserRole) -> Result<TokenPair> {
        let now = Utc::now();
        // calculamos expiración.
        let expiration = now + Duration::minutes(self.access_expiration_minutes);
        
        // creamos el claim.
        let claims = Claims {
            sub: user_id.to_string(),
            role,
            exp: expiration.timestamp() as usize,
            iat: now.timestamp() as usize,
            jti: Uuid::new_v4().to_string(),
        };

        // firmamos el token.
        let access_token = encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.secret.as_bytes()),
        ).map_err(|e| anyhow!("error creando jwt: {}", e))?;

        // para el refresh token, en un caso real, generaríamos un string random opaco
        // y lo guardaríamos en bbdd asociado al usuario.
        // acá simplificamos generando otro jwt con más duración o un uuid simple.
        // lo correcto es uuid opaco almacenado.
        let refresh_token = Uuid::new_v4().to_string();

        Ok(TokenPair {
            access_token,
            refresh_token,
        })
    }

    pub fn validate_token(&self, token: &str) -> Result<Claims> {
        let token_data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()),
            &Validation::default(),
        ).map_err(|e| anyhow!("token inválido: {}", e))?;

        Ok(token_data.claims)
    }
}
