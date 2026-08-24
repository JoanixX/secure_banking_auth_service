//! Every password operation goes through this module, so swapping the
//! algorithm is a one-file change.

use anyhow::{anyhow, Result};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};

/// Hash a password with Argon2id and a fresh random salt.
///
/// Argon2id is memory-hard: an attacker with a GPU or an ASIC has to pay for
/// memory bandwidth per guess, not just arithmetic. bcrypt's small fixed
/// working set is what makes it cheap to parallelize by comparison.
pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("failed to hash password: {e}"))?
        .to_string();

    Ok(hash)
}

/// Verify a password against a stored PHC string.
///
/// A malformed stored hash is an error, not a `false`: silently treating
/// corrupt data as a failed login would hide the corruption.
pub fn verify_password(password: &str, password_hash: &str) -> Result<bool> {
    let parsed = PasswordHash::new(password_hash)
        .map_err(|e| anyhow!("stored password hash is malformed: {e}"))?;

    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_verifies_against_its_own_hash() {
        let hash = hash_password("correct horse battery staple").unwrap();
        assert!(verify_password("correct horse battery staple", &hash).unwrap());
    }

    #[test]
    fn a_wrong_password_does_not_verify() {
        let hash = hash_password("correct horse battery staple").unwrap();
        assert!(!verify_password("Correct horse battery staple", &hash).unwrap());
    }

    #[test]
    fn the_same_password_hashes_differently_each_time() {
        let first = hash_password("repeated").unwrap();
        let second = hash_password("repeated").unwrap();
        assert_ne!(first, second, "a random salt must be applied per hash");
    }

    #[test]
    fn a_malformed_stored_hash_is_an_error() {
        assert!(verify_password("anything", "not-a-phc-string").is_err());
    }
}
