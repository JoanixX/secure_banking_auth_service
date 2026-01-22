use serde::{Deserialize, Serialize};
use validator::Validate;

// dtos (data transfer objects). 
// definen estrictamente qué entra y sale de nuestra api.
// usamos 'validator' para asegurar que el email sea email, password seguro, etc.

#[derive(Debug, Deserialize, Validate)]
pub struct RegisterRequest {
    #[validate(email(message = "el email no es válido"))]
    pub email: String,
    
    #[validate(length(min = 8, message = "la contraseña debe tener al menos 8 caracteres"))]
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: usize,
}

#[derive(Debug, Deserialize)]
pub struct RefreshTokenRequest {
    pub refresh_token: String,
}
