//! NIP-98 HTTP auth events (kind 27235): sign-in, per-request auth and step-up (B §5).

use std::collections::HashMap;
use std::sync::Mutex;

use nostr::{Event, JsonUtil};

pub const KIND_HTTP_AUTH: u16 = 27235;

/// What a checked event says.
#[derive(Debug, Clone)]
pub struct Verified {
    pub pubkey: String,
    pub id: String,
    pub created_at: i64,
    pub challenge: Option<String>,
    pub payload: Option<String>,
}

/// What the event must carry.
pub struct Expect<'a> {
    /// `u` must equal one of these (the request's URL at each of the server's addresses).
    pub urls: &'a [String],
    pub method: &'a str,
    pub now: i64,
    /// `created_at` must be within this many seconds of `now`.
    pub window: i64,
    /// Events signed before this are refused (server start).
    pub not_before: Option<i64>,
}

fn tag<'e>(ev: &'e Event, name: &str) -> Option<&'e str> {
    ev.tags.iter().find_map(|t| {
        let s = t.as_slice();
        (s.len() >= 2 && s[0] == name).then(|| s[1].as_str())
    })
}

/// Why a NIP-98 event was refused: deliberately nothing more, so no caller can echo detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rejected;

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("rejected")
    }
}

impl std::error::Error for Rejected {}

/// Parse and check an event given as JSON text.
pub fn verify_json(json: &str, exp: &Expect<'_>) -> Result<Verified, Rejected> {
    if json.len() > 16 * 1024 {
        return Err(Rejected);
    }
    let ev = Event::from_json(json).map_err(|_| Rejected)?;
    verify_event(&ev, exp)
}

/// `Authorization: Nostr <base64 event>`.
pub fn verify_header(value: &str, exp: &Expect<'_>) -> Result<Verified, Rejected> {
    let b64 = value.strip_prefix("Nostr ").ok_or(Rejected)?.trim();
    let raw = crate::util::b64std_decode(b64).or_else(|| crate::util::b64url_decode(b64)).ok_or(Rejected)?;
    let json = String::from_utf8(raw).map_err(|_| Rejected)?;
    verify_json(&json, exp)
}

pub fn verify_event(ev: &Event, exp: &Expect<'_>) -> Result<Verified, Rejected> {
    if ev.kind.as_u16() != KIND_HTTP_AUTH {
        return Err(Rejected);
    }
    ev.verify().map_err(|_| Rejected)?;
    let created = ev.created_at.as_secs() as i64;
    if (exp.now - created).abs() > exp.window {
        return Err(Rejected);
    }
    if let Some(nb) = exp.not_before {
        if created < nb {
            return Err(Rejected);
        }
    }
    let u = tag(ev, "u").ok_or(Rejected)?;
    if !exp.urls.iter().any(|x| x == u) {
        return Err(Rejected);
    }
    let m = tag(ev, "method").ok_or(Rejected)?;
    if !m.eq_ignore_ascii_case(exp.method) {
        return Err(Rejected);
    }
    Ok(Verified {
        pubkey: ev.pubkey.to_hex(),
        id: ev.id.to_hex(),
        created_at: created,
        challenge: tag(ev, "challenge").map(str::to_string),
        payload: tag(ev, "payload").map(|s| s.to_ascii_lowercase()),
    })
}

/// Accepted per-request event IDs, remembered for 120 seconds. Bounded: when full of live
/// entries it refuses (fail closed).
pub struct ReplayMemory {
    map: Mutex<HashMap<String, i64>>,
    max: usize,
}

impl Default for ReplayMemory {
    fn default() -> Self {
        ReplayMemory { map: Mutex::new(HashMap::new()), max: 100_000 }
    }
}

impl ReplayMemory {
    /// `true` the first time `id` is seen within its window.
    pub fn first_use(&self, id: &str, now: i64) -> bool {
        let mut g = self.map.lock().unwrap();
        if let Some(&exp) = g.get(id) {
            if exp > now {
                return false;
            }
        }
        if g.len() >= self.max {
            g.retain(|_, exp| *exp > now);
            if g.len() >= self.max {
                return false;
            }
        }
        g.insert(id.to_string(), now + 120);
        true
    }
}

/// Accepts `npub1…` or 64-character hex; returns lowercase hex.
pub fn normalize_pubkey(s: &str) -> Option<String> {
    let s = s.trim();
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(s.to_ascii_lowercase());
    }
    use nostr::FromBech32;
    nostr::PublicKey::from_bech32(s).ok().map(|p| p.to_hex())
}
