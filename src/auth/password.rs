//! argon2id hashing. Only `limiter`-guarded callers check passwords (see `auth::check_password`).

use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;

pub fn hash(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(password.as_bytes(), &salt).expect("argon2 hash").to_string()
}

pub fn verify(password: &str, stored: &str) -> bool {
    match PasswordHash::new(stored) {
        Ok(h) => Argon2::default().verify_password(password.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

/// Runs argon2 against a fixed hash so an unknown account takes as long as a known one.
pub fn burn(password: &str) {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let h = DUMMY.get_or_init(|| hash("not a real password"));
    let _ = verify(password, h);
}

/// Password rules: 8 to 1024 characters.
pub fn acceptable(password: &str) -> bool {
    let n = password.chars().count();
    (8..=1024).contains(&n)
}
