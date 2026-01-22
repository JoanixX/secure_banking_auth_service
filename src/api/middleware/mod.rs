use axum::{
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::Response,
};
use crate::{config::Config, infra::security::token::TokenService};
use std::sync::Arc;

// middleware de autenticación.
// intercepta cada request, busca el header authorization, valida el jwt.
// si todo ok, pasa. si no, devuelve 401.

pub async fn auth_middleware(
    State(config): State<Config>,
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    // 1. obtener el header authorization
    let auth_header = request.headers()
        .get(header::AUTHORIZATION)
        .and_then(|header| header.to_str().ok());

    let auth_header = if let Some(auth_header) = auth_header {
        auth_header
    } else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    // 2. verificar formato "Bearer <token>"
    if !auth_header.starts_with("Bearer ") {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let token = &auth_header[7..];

    // 3. validar el token
    // instanciamos el servicio de tokens (normalmente lo inyectaríamos, aquí lo creamos on the fly)
    let token_service = TokenService::new(config.jwt_secret.clone(), config.jwt_expiration_minutes);
    
    match token_service.validate_token(token) {
        Ok(claims) => {
            // 4. inyectar claims en la request para que los handlers sepan quién es el usuario
            request.extensions_mut().insert(claims);
            Ok(next.run(request).await)
        },
        Err(_) => Err(StatusCode::UNAUTHORIZED),
    }
}
