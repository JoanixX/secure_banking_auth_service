use argon2::{
    password_hash::{
        rand_core::OsRng,
        PasswordHash, PasswordHasher, PasswordVerifier, SaltString
    },
    Argon2
};
use anyhow::{Result, Context};

// este módulo encapsula toda la lógica de hasheo.
// si mañana queremos cambiar de argon2 a scrypt, solo tocamos este archivo.

pub fn hash_password(password: &str) -> Result<String> {
    // generamos un salt aleatorio criptográficamente seguro.
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    
    // hasheamos. esto consume memoria y cpu a propósito para hacerlo lento contra fuerza bruta.
    let password_hash = argon2.hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("error hasheando password: {}", e))?
        .to_string();
        
    Ok(password_hash)
}

pub fn verify_password(password: &str, password_hash: &str) -> Result<bool> {
    // parseamos el hash guardado.
    let parsed_hash = PasswordHash::new(password_hash)
        .map_err(|e| anyhow::anyhow!("hash inválido almacenado: {}", e))?;
        
    // verificamos.
    let result = Argon2::default().verify_password(password.as_bytes(), &parsed_hash);
    
    Ok(result.is_ok())
}
