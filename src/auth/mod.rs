//! Who is calling (B §5): sessions, minted tokens and per-request NIP-98, plus the shared checks
//! every credential route uses (password limiter, step-up, revocation).

pub mod limiter;
pub mod nip98;
pub mod password;
pub mod routes;

use std::net::IpAddr;

use axum::http::{header, HeaderMap, Method};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{Map, Value};

use crate::config::Config;
use crate::db::DbError;
use crate::error::ApiError;
use crate::routes::{Ctx, Scope};
use crate::server::State;

/// How the caller authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerKind {
    Session,
    Nip98,
    Device,
    Api,
    Mcp,
    PeerApp,
    /// A registered job writing for a person on its own schedule (`jobs::caller`). Never a token.
    Job(&'static str),
    /// An importer writing for a person (`records::import_rows`). Never a token.
    Importer(&'static str),
}

impl CallerKind {
    pub fn token_kind(&self) -> &'static str {
        match self {
            CallerKind::Session => "session",
            CallerKind::Nip98 => "nip98",
            CallerKind::Device => "device",
            CallerKind::Api => "api",
            CallerKind::Mcp => "mcp",
            CallerKind::PeerApp => "peer_app",
            CallerKind::Job(_) => "job",
            CallerKind::Importer(_) => "importer",
        }
    }
    fn from_token_kind(s: &str) -> Option<Self> {
        Some(match s {
            "session" => CallerKind::Session,
            "device" => CallerKind::Device,
            "api" => CallerKind::Api,
            "mcp" => CallerKind::Mcp,
            "peer_app" => CallerKind::PeerApp,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Caller {
    pub user_id: String,
    pub username: String,
    pub is_admin: bool,
    pub kind: CallerKind,
    pub token_id: Option<String>,
    pub scopes: Vec<Scope>,
    /// `None` means every household the person belongs to.
    pub households: Option<Vec<String>>,
    pub vis_private: bool,
    pub vis_household: bool,
    /// The key that signed this request (NIP-98) or started this session.
    pub pubkey: Option<String>,
    /// A per-request NIP-98 event's `payload` tag, already checked equal to the body's hash.
    pub nip98_payload: bool,
    pub trusted_device_id: Option<String>,
    /// The session came in the browser's cookie, not in an `Authorization` header.
    pub via_cookie: bool,
}

impl Caller {
    /// A person acting directly: a session or a signed request. Never a minted token.
    pub fn is_person(&self) -> bool {
        matches!(self.kind, CallerKind::Session | CallerKind::Nip98)
    }

    /// A key rather than a person or a paired screen (TS §12.5).
    pub fn is_agent(&self) -> bool {
        matches!(self.kind, CallerKind::Api | CallerKind::Mcp | CallerKind::PeerApp)
    }

    pub fn has_scope(&self, s: Scope) -> bool {
        self.scopes.contains(&s)
    }

    pub fn allows_household(&self, household_id: &str) -> bool {
        match &self.households {
            None => true,
            Some(list) => list.iter().any(|h| h == household_id),
        }
    }

    pub fn allows_visibility(&self, v: &str) -> bool {
        match v {
            "private" => self.vis_private,
            "household" => self.vis_household,
            _ => false,
        }
    }

    /// `user:<id>` for a person or a paired device, `agent:<token id>` for a key (B §4),
    /// `job:<kind>` and `importer:<name>` for the server's own writers.
    pub fn provenance(&self) -> String {
        match self.kind {
            CallerKind::Job(kind) => format!("job:{kind}"),
            CallerKind::Importer(name) => format!("importer:{name}"),
            _ if self.is_agent() => format!("agent:{}", self.token_id.as_deref().unwrap_or("")),
            _ => format!("user:{}", self.user_id),
        }
    }

    /// The visibilities, sorted and comma-joined (feed cursors bind this).
    pub fn vis_key(&self) -> String {
        let mut v = vec![];
        if self.vis_household {
            v.push("household");
        }
        if self.vis_private {
            v.push("private");
        }
        v.join(",")
    }
}

/// The client address: the TCP peer, or, only when the peer is a trusted proxy, the right-most
/// `X-Forwarded-For` address that isn't itself a trusted proxy.
pub fn client_ip(cfg: &Config, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let peer = crate::config::unmap(peer);
    if !cfg.is_trusted_proxy(peer) {
        return peer;
    }
    let joined: Vec<String> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect();
    let all = joined.join(",");
    for part in all.split(',').rev() {
        if let Ok(ip) = part.trim().parse::<IpAddr>() {
            let ip = crate::config::unmap(ip);
            if !cfg.is_trusted_proxy(ip) {
                return ip;
            }
        } else {
            break;
        }
    }
    peer
}

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for v in headers.get_all(header::COOKIE) {
        let Ok(s) = v.to_str() else { continue };
        for part in s.split(';') {
            let mut kv = part.trim().splitn(2, '=');
            if kv.next() == Some(name) {
                if let Some(val) = kv.next() {
                    return Some(val.trim().to_string());
                }
            }
        }
    }
    None
}

fn json_list(s: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(s).unwrap_or_default()
}

/// Resolve the request's credential. `Ok(None)`: none sent. `Err(())`: one was sent and is no good.
/// The bool is whether it came from the session cookie.
pub async fn resolve(
    state: &State,
    method: &Method,
    urls: &[String],
    headers: &HeaderMap,
    body_hash: &str,
) -> Result<Option<(Caller, bool)>, ()> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ") {
            return token_caller(state, tok.trim(), None).await.map(|c| Some((c, false)));
        }
        if auth.starts_with("Nostr ") {
            let now = state.clock.unix();
            let v = nip98::verify_header(
                auth,
                &nip98::Expect {
                    urls,
                    method: method.as_str(),
                    now,
                    window: 60,
                    not_before: Some(state.started_unix),
                },
            )
            .map_err(|_| ())?;
            if let Some(p) = &v.payload {
                if p != body_hash {
                    return Err(());
                }
            }
            if !state.replay.first_use(&v.id, now) {
                return Err(());
            }
            let pk = v.pubkey.clone();
            let has_payload = v.payload.is_some();
            let row = state
                .db
                .read(move |tx| -> Result<_, DbError> {
                    Ok(tx
                        .query_row(
                            "SELECT u.id, u.username, u.role FROM user_nostr_keys k JOIN users u ON u.id = k.user_id
                             WHERE k.pubkey = ?1 AND u.status = 'active'",
                            [&pk],
                            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
                        )
                        .optional()?)
                })
                .await
                .map_err(|_| ())?;
            let (user_id, username, role) = row.ok_or(())?;
            return Ok(Some((
                Caller {
                    user_id,
                    username,
                    is_admin: role == "admin",
                    kind: CallerKind::Nip98,
                    token_id: None,
                    scopes: vec![Scope::Read, Scope::Draft, Scope::Write],
                    households: None,
                    vis_private: true,
                    vis_household: true,
                    pubkey: Some(v.pubkey),
                    nip98_payload: has_payload,
                    trusted_device_id: None,
                    via_cookie: false,
                },
                false,
            )));
        }
        return Err(());
    }
    if let Some(tok) = cookie(headers, &state.cfg.session_cookie()) {
        if tok.is_empty() {
            return Ok(None);
        }
        return token_caller(state, &tok, Some("session")).await.map(|c| Some((Caller { via_cookie: true, ..c }, true)));
    }
    Ok(None)
}

/// Look a bearer secret up. `only_kind` restricts it (the session cookie carries sessions only).
pub async fn token_caller(state: &State, secret: &str, only_kind: Option<&'static str>) -> Result<Caller, ()> {
    if secret.len() > 200 {
        return Err(());
    }
    let hash = crate::util::secret_hash(secret);
    let now = state.now();
    let row = state
        .db
        .read(move |tx| -> Result<_, DbError> {
            Ok(tx
                .query_row(
                    "SELECT t.id, t.kind, t.household_ids_json, t.allowed_visibilities_json, t.scopes_json,
                            t.signed_in_with_pubkey, t.trusted_device_id, t.expires_utc, t.last_used_utc,
                            u.id, u.username, u.role
                     FROM auth_tokens t JOIN users u ON u.id = t.user_id
                     WHERE t.token_hash = ?1 AND u.status = 'active'",
                    [&hash],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, Option<String>>(5)?,
                            r.get::<_, Option<String>>(6)?,
                            r.get::<_, Option<String>>(7)?,
                            r.get::<_, Option<String>>(8)?,
                            r.get::<_, String>(9)?,
                            r.get::<_, String>(10)?,
                            r.get::<_, String>(11)?,
                        ))
                    },
                )
                .optional()?)
        })
        .await
        .map_err(|_| ())?;
    let (tid, kind, hh, vis, scopes, pubkey, device, expires, last_used, user_id, username, role) = row.ok_or(())?;
    if let Some(k) = only_kind {
        if kind != k {
            return Err(());
        }
    }
    if let Some(exp) = &expires {
        if exp.as_str() <= now.as_str() {
            return Err(());
        }
    }
    let kind = CallerKind::from_token_kind(&kind).ok_or(())?;
    // Record use at most once a minute; a session's lifetime slides with use.
    let stale = last_used.as_deref().map(|l| {
        crate::clock::parse_utc(l).map(|t| (state.clock.now() - t).whole_seconds() > 60).unwrap_or(true)
    });
    if stale.unwrap_or(true) {
        let tid2 = tid.clone();
        let now2 = now.clone();
        let new_exp = (kind == CallerKind::Session)
            .then(|| crate::clock::fmt_utc(state.clock.now() + time::Duration::days(SESSION_DAYS)));
        let _ = state
            .db
            .write(move |tx| -> Result<(), DbError> {
                tx.execute("UPDATE auth_tokens SET last_used_utc = ?2 WHERE id = ?1", params![tid2, now2])?;
                if let Some(e) = new_exp {
                    tx.execute("UPDATE auth_tokens SET expires_utc = ?2 WHERE id = ?1", params![tid2, e])?;
                }
                Ok(())
            })
            .await;
    }
    let hh_list = json_list(&hh);
    let vis_list = json_list(&vis);
    let mut scope_list: Vec<Scope> = json_list(&scopes).iter().filter_map(|s| Scope::parse(s)).collect();
    if kind == CallerKind::Session {
        scope_list = vec![Scope::Read, Scope::Draft, Scope::Write];
    }
    Ok(Caller {
        user_id,
        username,
        is_admin: role == "admin",
        kind,
        token_id: Some(tid),
        scopes: scope_list,
        households: if hh_list.iter().any(|h| h == "*") { None } else { Some(hh_list) },
        vis_private: vis_list.iter().any(|v| v == "private"),
        vis_household: vis_list.iter().any(|v| v == "household"),
        pubkey,
        nip98_payload: false,
        trusted_device_id: device,
        via_cookie: false,
    })
}

pub const SESSION_DAYS: i64 = 30;
pub const DEVICE_DAYS: i64 = 180;
pub const MAX_DEVICES: i64 = 10;

/// Mint a session in `tx`. Returns the secret (shown once).
pub fn create_session(
    tx: &Transaction<'_>,
    state: &State,
    user_id: &str,
    pubkey: Option<&str>,
    with_password: bool,
    device_id: Option<&str>,
    label: &str,
) -> rusqlite::Result<String> {
    let secret = crate::util::random_secret();
    let now = state.clock.now();
    tx.execute(
        "INSERT INTO auth_tokens (id, user_id, token_hash, kind, label, scopes_json, signed_in_with_pubkey,
            signed_in_with_password, trusted_device_id, expires_utc, created_utc, last_used_utc)
         VALUES (?1, ?2, ?3, 'session', ?4, '[\"read\",\"draft\",\"write\"]', ?5, ?6, ?7, ?8, ?9, ?9)",
        params![
            crate::util::new_id(),
            user_id,
            crate::util::secret_hash(&secret),
            label,
            pubkey,
            with_password as i64,
            device_id,
            crate::clock::fmt_utc(now + time::Duration::days(SESSION_DAYS)),
            crate::clock::fmt_utc(now),
        ],
    )?;
    Ok(secret)
}

/// Issue a trusted device for `user_id`, keeping at most 10. Returns (id, secret).
pub fn issue_device(tx: &Transaction<'_>, state: &State, user_id: &str, label: &str) -> rusqlite::Result<(String, String)> {
    let now = state.clock.now();
    let id = crate::util::new_id();
    let secret = crate::util::random_secret();
    tx.execute(
        "INSERT INTO trusted_devices (id, user_id, token_hash, label, created_utc, last_used_utc, expires_utc)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6)",
        params![
            id,
            user_id,
            crate::util::secret_hash(&secret),
            label,
            crate::clock::fmt_utc(now),
            crate::clock::fmt_utc(now + time::Duration::days(DEVICE_DAYS))
        ],
    )?;
    tx.execute(
        "DELETE FROM trusted_devices WHERE user_id = ?1 AND id NOT IN
           (SELECT id FROM trusted_devices WHERE user_id = ?1 ORDER BY last_used_utc DESC, created_utc DESC LIMIT ?2)",
        params![user_id, MAX_DEVICES],
    )?;
    Ok((id, secret))
}

/// The trusted device a cookie names, if it is valid for `user_id`.
pub fn device_for(tx: &Transaction<'_>, state: &State, headers: &HeaderMap, user_id: &str) -> rusqlite::Result<Option<String>> {
    let Some(secret) = cookie(headers, &state.cfg.device_cookie()) else { return Ok(None) };
    let now = state.now();
    tx.query_row(
        "SELECT id FROM trusted_devices WHERE token_hash = ?1 AND user_id = ?2 AND expires_utc > ?3",
        params![crate::util::secret_hash(&secret), user_id, now],
        |r| r.get(0),
    )
    .optional()
}

/// Revocation after a credential change (B §5, rule 8): every session and token the user holds
/// except `keep_token`, and every trusted device except `keep_device`.
pub fn revoke_all_but(
    tx: &Transaction<'_>,
    user_id: &str,
    keep_token: Option<&str>,
    keep_device: Option<&str>,
) -> rusqlite::Result<()> {
    // Every other session, and every token minted under the old credentials (TS
    // TestInvAuthPasswordChangeRevokesOthersKeepsCurrent).
    tx.execute("DELETE FROM auth_tokens WHERE user_id = ?1 AND id IS NOT ?2", params![user_id, keep_token])?;
    tx.execute("DELETE FROM trusted_devices WHERE user_id = ?1 AND id IS NOT ?2", params![user_id, keep_device])?;
    Ok(())
}

/// What happened to a password check.
pub enum PasswordOutcome {
    Ok,
    Wrong,
    Limited,
}

/// The one place a password is checked (TS §8 mechanism 1). `account_key` is the account's ID, or
/// the normalized identifier when there is no such account.
pub async fn check_password(
    state: &State,
    ip: IpAddr,
    account_key: &str,
    device_id: Option<String>,
    stored_hash: Option<String>,
    password: String,
) -> PasswordOutcome {
    let now = state.clock.unix();
    let res = match state.limiter.reserve(ip, account_key, device_id.as_deref(), now) {
        Ok(r) => r,
        Err(_) => return PasswordOutcome::Limited,
    };
    let ok = tokio::task::spawn_blocking(move || match stored_hash {
        Some(h) => password::verify(&password, &h),
        None => {
            password::burn(&password);
            false
        }
    })
    .await
    .unwrap_or(false);
    if ok {
        state.limiter.refund(res);
        return PasswordOutcome::Ok;
    }
    if let Some(dev) = device_id {
        if state.limiter.device_exhausted(&dev, now) {
            let _ = state
                .db
                .write(move |tx| -> Result<(), DbError> {
                    tx.execute("DELETE FROM trusted_devices WHERE id = ?1", [dev])?;
                    Ok(())
                })
                .await;
        }
    }
    PasswordOutcome::Wrong
}

/// A step-up proof for `user_id` on this request (B §5): `current_password` in the body, a NIP-98
/// step-up header, or a per-request NIP-98 signature with a payload tag, from a key the account
/// already had. Every failure is the same `403`; a limiter refusal is `429`.
pub async fn step_up(state: &State, ctx: &Ctx, body: &Map<String, Value>, user_id: &str) -> Result<(), ApiError> {
    // Per-request signature with payload, by a key on this account.
    if let Some(c) = &ctx.caller {
        if c.kind == CallerKind::Nip98 && c.nip98_payload && c.user_id == user_id {
            return Ok(());
        }
    }
    if let Some(hv) = ctx.headers.get(state.cfg.step_up_header().as_str()).and_then(|v| v.to_str().ok()) {
        let now = state.clock.unix();
        let v = nip98::verify_header(
            hv,
            &nip98::Expect { urls: &ctx.urls, method: ctx.method.as_str(), now, window: 60, not_before: None },
        )
        .map_err(|_| ApiError::Forbidden)?;
        if v.payload.as_deref() != Some(ctx.body_hash.as_str()) {
            return Err(ApiError::Forbidden);
        }
        let challenge = v.challenge.clone().ok_or(ApiError::Forbidden)?;
        let uid = user_id.to_string();
        let nows = state.now();
        let pk = v.pubkey.clone();
        let ok = state
            .db
            .write(move |tx| -> Result<bool, DbError> {
                let on_account: bool = tx
                    .query_row(
                        "SELECT 1 FROM user_nostr_keys WHERE pubkey = ?1 AND user_id = ?2",
                        params![pk, uid],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                if !on_account {
                    return Ok(false);
                }
                let n = tx.execute(
                    "UPDATE auth_challenges SET used_utc = ?3 WHERE challenge = ?1 AND purpose = 'step_up'
                     AND user_id = ?2 AND used_utc IS NULL AND expires_utc > ?3",
                    params![challenge, uid, nows],
                )?;
                Ok(n == 1)
            })
            .await
            .map_err(ApiError::from)?;
        return if ok { Ok(()) } else { Err(ApiError::Forbidden) };
    }
    if let Some(pw) = body.get("current_password").and_then(Value::as_str) {
        let uid = user_id.to_string();
        let headers = ctx.headers.clone();
        let st = state.clone();
        let (hash, device) = state
            .db
            .read(move |tx| -> Result<_, DbError> {
                let h: Option<String> = tx
                    .query_row("SELECT password_hash FROM users WHERE id = ?1", [&uid], |r| r.get(0))
                    .optional()?
                    .flatten();
                let d = device_for(tx, &st, &headers, &uid)?;
                Ok((h, d))
            })
            .await
            .map_err(ApiError::from)?;
        return match check_password(state, ctx.ip, user_id, device, hash, pw.to_string()).await {
            PasswordOutcome::Ok => Ok(()),
            PasswordOutcome::Wrong => Err(ApiError::Forbidden),
            PasswordOutcome::Limited => Err(ApiError::RateLimited),
        };
    }
    Err(ApiError::Forbidden)
}

/// A one-time challenge for `purpose`, valid for `ttl` seconds.
pub fn new_challenge(
    tx: &Transaction<'_>,
    state: &State,
    purpose: &str,
    user_id: Option<&str>,
    ttl: i64,
) -> rusqlite::Result<(String, String)> {
    let c = hex::encode(rand::random::<[u8; 32]>());
    let exp = crate::clock::fmt_utc(state.clock.now() + time::Duration::seconds(ttl));
    tx.execute(
        "INSERT INTO auth_challenges (challenge, purpose, user_id, expires_utc) VALUES (?1, ?2, ?3, ?4)",
        params![c, purpose, user_id, exp],
    )?;
    Ok((c, exp))
}

/// `Set-Cookie` values.
pub fn set_cookie(cfg: &Config, name: &str, value: &str, path: &str, max_age: i64) -> String {
    let secure = if cfg.secure_cookies() { "; Secure" } else { "" };
    format!("{name}={value}; Path={path}; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}")
}

pub fn clear_cookie(cfg: &Config, name: &str, path: &str) -> String {
    set_cookie(cfg, name, "", path, 0)
}
