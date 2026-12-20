//! Small helpers shared by every module.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256};

/// A new UUIDv7 as text.
pub fn new_id() -> String {
    uuid::Uuid::now_v7().to_string()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

pub fn b64std(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64std_decode(s: &str) -> Option<Vec<u8>> {
    STANDARD.decode(s).ok()
}

/// 32 random bytes, base64url: the form every bearer secret takes (tokens, device cookies, links).
pub fn random_secret() -> String {
    b64url(&rand::random::<[u8; 32]>())
}

/// The stored form of a bearer secret: SHA-256 of the raw bytes when it decodes, else of the text.
pub fn secret_hash(secret: &str) -> String {
    match b64url_decode(secret) {
        Some(raw) if raw.len() == 32 => sha256_hex(&raw),
        _ => sha256_hex(secret.as_bytes()),
    }
}

/// Constant-time equality for short secrets.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A whole number in `[min, max]` from a query value, or `None`. Absent or empty takes `default`.
pub fn parse_limit(v: Option<&str>, min: i64, max: i64, default: i64) -> Option<i64> {
    match v {
        None | Some("") => Some(default),
        Some(s) => {
            if !s.bytes().all(|b| b.is_ascii_digit()) || s.len() > 6 {
                return None;
            }
            let n: i64 = s.parse().ok()?;
            (min..=max).contains(&n).then_some(n)
        }
    }
}

/// Text checks shared by validators: no control characters except tab and newline when allowed.
pub fn has_controls(s: &str, allow_newlines: bool) -> bool {
    s.chars().any(|c| c.is_control() && !(allow_newlines && (c == '\n' || c == '\t' || c == '\r')))
}

/// A plain message error for command-line paths that run inside a database transaction.
#[derive(Debug)]
pub struct Msg(pub String);

impl From<String> for Msg {
    fn from(s: String) -> Self {
        Msg(s)
    }
}

impl From<&str> for Msg {
    fn from(s: &str) -> Self {
        Msg(s.to_string())
    }
}

impl From<crate::db::DbError> for Msg {
    fn from(e: crate::db::DbError) -> Self {
        Msg(e.to_string())
    }
}

impl From<Msg> for String {
    fn from(m: Msg) -> Self {
        m.0
    }
}
