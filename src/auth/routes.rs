//! Sign-in, tokens, devices, pairing and the person's own account (B §5, §6).

use axum::body::Bytes;
use axum::extract::{Path, State as AxState};
use axum::http::{header, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Map, Value};

use super::{nip98, CallerKind, PasswordOutcome};
use crate::accounts::{normalize_email, session_response};
use crate::db::DbError;
use crate::error::{ApiError, ApiResult};
use crate::routes::{json_object, Access, Ctx, RouteTable};
use crate::server::State;

pub fn register(t: &mut RouteTable) {
    t.add(Method::POST, "/auth/nostr/challenge", Access::Public, challenge);
    t.add(Method::POST, "/auth/nostr/verify", Access::PublicCookieWrite, verify);
    t.add(Method::POST, "/auth/login", Access::PublicCookieWrite, login);
    t.add(Method::POST, "/auth/logout", Access::PublicCookieWrite, logout);
    t.add(Method::POST, "/auth/password-reset", Access::Public, password_reset);
    t.add(Method::POST, "/auth/password-reset/confirm", Access::PublicCookieWrite, password_reset_confirm);
    t.add(Method::POST, "/auth/email-verify/confirm", Access::PublicCookieWrite, email_verify_confirm);
    t.add(Method::POST, "/auth/device/authorize", Access::Public, device_authorize);
    t.add(Method::POST, "/auth/device/approve", Access::Session, device_approve);
    t.add(Method::POST, "/auth/device/token", Access::Public, device_token);
    t.add(Method::GET, "/auth/tokens", Access::Session, list_tokens);
    t.add(Method::POST, "/auth/tokens", Access::Session, mint_token);
    t.add(Method::PATCH, "/auth/tokens/{id}", Access::Session, edit_token);
    t.add(Method::DELETE, "/auth/tokens/{id}", Access::Session, revoke_token);
    t.add(Method::GET, "/me/profile", Access::Session, get_profile);
    t.add(Method::PATCH, "/me/profile", Access::Session, patch_profile);
    t.add(Method::GET, "/me/nostr-keys", Access::Session, list_keys);
    t.add(Method::POST, "/me/nostr-keys", Access::Session, add_key);
    t.add(Method::DELETE, "/me/nostr-keys/{pubkey}", Access::Session, remove_key);
    t.add(Method::GET, "/me/devices", Access::Session, list_devices);
    t.add(Method::DELETE, "/me/devices/{id}", Access::Session, revoke_device);
}

fn rate(s: &State, ctx: &Ctx, what: &str) -> ApiResult<()> {
    let key = format!("{what}:{}", super::limiter::address_key(ctx.ip));
    if s.limiter.rate.allow(&key, s.clock.unix()) {
        Ok(())
    } else {
        Err(ApiError::RateLimited)
    }
}

fn opt_body(body: &Bytes) -> ApiResult<Map<String, Value>> {
    if body.is_empty() {
        Ok(Map::new())
    } else {
        json_object(body)
    }
}

async fn challenge(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    rate(&s, &ctx, "challenge")?;
    let b = opt_body(&body)?;
    let purpose = b.get("purpose").and_then(Value::as_str).unwrap_or("sign_in").to_string();
    let user = match purpose.as_str() {
        "sign_in" => None,
        "add_key" | "step_up" => match &ctx.caller {
            Some(c) if c.is_person() => Some(c.user_id.clone()),
            _ => return Err(ApiError::Unauthorized),
        },
        _ => return Err(ApiError::Validation("purpose".into())),
    };
    let ttl = if purpose == "sign_in" { 60 } else { 300 };
    let st = s.clone();
    let (c, exp) = s
        .db
        .write(move |tx| -> Result<_, DbError> { Ok(super::new_challenge(tx, &st, &purpose, user.as_deref(), ttl)?) })
        .await?;
    Ok(Json(json!({"challenge": c, "expires_utc": exp})).into_response())
}

/// `POST /auth/nostr/verify` with `{event, remember_device?, bearer?}`. The event is a NIP-98 event
/// for this URL and method carrying an unused `sign_in` challenge.
async fn verify(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    rate(&s, &ctx, "verify")?;
    let b = json_object(&body)?;
    let ev = match b.get("event") {
        Some(Value::Object(m)) => Value::Object(m.clone()).to_string(),
        Some(Value::String(t)) => t.clone(),
        _ => return Err(ApiError::BadRequest(crate::error::bad::BODY)),
    };
    let remember = b.get("remember_device").and_then(Value::as_bool).unwrap_or(false);
    let bearer = b.get("bearer").and_then(Value::as_bool).unwrap_or(false);
    let url = format!("{}/api/v1/auth/nostr/verify", s.cfg.public_url);
    let v = nip98::verify_json(
        &ev,
        &nip98::Expect { url: &url, method: "POST", now: s.clock.unix(), window: 60, not_before: None },
    )
    .map_err(|_| ApiError::Unauthorized)?;
    let challenge = v.challenge.clone().ok_or(ApiError::Unauthorized)?;
    let st = s.clone();
    let pk = v.pubkey.clone();
    enum Out {
        Session(String, Option<String>),
        NeedsProfile(String),
        NoAccount,
    }
    let out = s
        .db
        .write(move |tx| -> ApiResult<Out> {
            let now = st.now();
            let n = tx.execute(
                "UPDATE auth_challenges SET used_utc = ?2 WHERE challenge = ?1 AND purpose = 'sign_in' AND used_utc IS NULL AND expires_utc > ?2",
                params![challenge, now],
            )?;
            if n != 1 {
                return Err(ApiError::Unauthorized);
            }
            let user: Option<(String, String)> = tx
                .query_row(
                    "SELECT u.id, u.status FROM user_nostr_keys k JOIN users u ON u.id = k.user_id WHERE k.pubkey = ?1",
                    [&pk],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((uid, status)) = user {
                if status != "active" {
                    return Err(ApiError::Unauthorized);
                }
                tx.execute("UPDATE user_nostr_keys SET last_used_utc = ?2 WHERE pubkey = ?1", params![pk, now])?;
                let dev = if remember { Some(super::issue_device(tx, &st, &uid, "Browser")?) } else { None };
                let sec = super::create_session(tx, &st, &uid, Some(&pk), false, dev.as_ref().map(|d| d.0.as_str()), "Nostr sign-in")?;
                return Ok(Out::Session(sec, dev.map(|d| d.1)));
            }
            let inv: Option<String> = tx
                .query_row(
                    "SELECT id FROM invitations WHERE nostr_pubkey = ?1 AND accepted_utc IS NULL AND expires_utc > ?2 ORDER BY created_utc DESC LIMIT 1",
                    params![pk, now],
                    |r| r.get(0),
                )
                .optional()?;
            match inv {
                Some(iid) => {
                    let ticket = crate::util::random_secret();
                    let exp = crate::clock::fmt_utc(st.clock.now() + time::Duration::minutes(10));
                    tx.execute(
                        "INSERT INTO auth_challenges (challenge, purpose, pubkey, invitation_id, expires_utc) VALUES (?1, 'signup', ?2, ?3, ?4)",
                        params![crate::util::secret_hash(&ticket), pk, iid, exp],
                    )?;
                    Ok(Out::NeedsProfile(ticket))
                }
                None => Ok(Out::NoAccount),
            }
        })
        .await?;
    match out {
        Out::Session(sec, dev) => session_response(&s, StatusCode::OK, &sec, dev.as_deref(), bearer, json!({})),
        Out::NeedsProfile(t) => Ok(Json(json!({"status": "needs_profile", "signup_ticket": t})).into_response()),
        Out::NoAccount => Ok((StatusCode::FORBIDDEN, Json(json!({"error": "ask your admin for an invitation"}))).into_response()),
    }
}

async fn login(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    rate(&s, &ctx, "login")?;
    let b = json_object(&body)?;
    let ident = b
        .get("username")
        .or_else(|| b.get("email"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let password = b.get("password").and_then(Value::as_str).unwrap_or("").to_string();
    if ident.is_empty() || password.is_empty() || password.len() > 4096 {
        return Err(ApiError::Unauthorized);
    }
    let remember = b.get("remember_device").and_then(Value::as_bool).unwrap_or(false);
    let bearer = b.get("bearer").and_then(Value::as_bool).unwrap_or(false);
    let st = s.clone();
    let headers = ctx.headers.clone();
    let id2 = ident.clone();
    let found = s
        .db
        .read(move |tx| -> Result<_, DbError> {
            let u: Option<(String, Option<String>, String)> = tx
                .query_row(
                    "SELECT id, password_hash, status FROM users WHERE username = ?1 OR (email = ?1 AND email_verified_utc IS NOT NULL)",
                    [&id2],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let dev = match &u {
                Some((uid, _, _)) => super::device_for(tx, &st, &headers, uid)?,
                None => None,
            };
            Ok((u, dev))
        })
        .await?;
    let (user, device) = found;
    let (account_key, hash, uid) = match &user {
        Some((uid, h, status)) if status == "active" => (uid.clone(), h.clone(), Some(uid.clone())),
        Some((uid, _, _)) => (uid.clone(), None, None),
        None => (format!("ident:{ident}"), None, None),
    };
    match super::check_password(&s, ctx.ip, &account_key, device.clone(), hash, password).await {
        PasswordOutcome::Limited => return Err(ApiError::RateLimited),
        PasswordOutcome::Wrong => return Err(ApiError::Unauthorized),
        PasswordOutcome::Ok => {}
    }
    let uid = uid.ok_or(ApiError::Unauthorized)?;
    let st = s.clone();
    let (sec, newdev) = s
        .db
        .write(move |tx| -> Result<_, DbError> {
            let now = st.now();
            let dev_id = match device {
                Some(d) => {
                    let exp = crate::clock::fmt_utc(st.clock.now() + time::Duration::days(super::DEVICE_DAYS));
                    tx.execute("UPDATE trusted_devices SET last_used_utc = ?2, expires_utc = ?3 WHERE id = ?1", params![d, now, exp])?;
                    (Some(d), None)
                }
                None if remember => {
                    let (id, secret) = super::issue_device(tx, &st, &uid, "Browser")?;
                    (Some(id), Some(secret))
                }
                None => (None, None),
            };
            let sec = super::create_session(tx, &st, &uid, None, true, dev_id.0.as_deref(), "Password sign-in")?;
            Ok((sec, dev_id.1))
        })
        .await?;
    session_response(&s, StatusCode::OK, &sec, newdev.as_deref(), bearer, json!({}))
}

/// Ends the current session and device; with a dead cookie it still clears the cookies.
async fn logout(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>) -> ApiResult<Response> {
    if let Some(c) = &ctx.caller {
        if c.kind == CallerKind::Session {
            let tid = c.token_id.clone();
            let dev = c.trusted_device_id.clone();
            s.db
                .write(move |tx| -> Result<(), DbError> {
                    tx.execute("DELETE FROM auth_tokens WHERE id = ?1 AND kind = 'session'", [tid])?;
                    if let Some(d) = dev {
                        tx.execute("DELETE FROM trusted_devices WHERE id = ?1", [d])?;
                    }
                    Ok(())
                })
                .await?;
        }
    }
    let mut resp = (StatusCode::OK, Json(json!({"status": "ok"}))).into_response();
    let h = resp.headers_mut();
    h.append(header::SET_COOKIE, super::clear_cookie(&s.cfg, &s.cfg.session_cookie(), "/").parse().map_err(ApiError::internal)?);
    h.append(
        header::SET_COOKIE,
        super::clear_cookie(&s.cfg, &s.cfg.device_cookie(), "/api/v1/auth").parse().map_err(ApiError::internal)?,
    );
    Ok(resp)
}

/// Always the same `202` (TS §10.7).
async fn password_reset(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    rate(&s, &ctx, "reset")?;
    let accepted = (StatusCode::ACCEPTED, Json(json!({"status": "accepted"}))).into_response();
    let Ok(b) = json_object(&body) else { return Ok(accepted) };
    let Some(email) = b.get("email").and_then(Value::as_str).and_then(normalize_email) else { return Ok(accepted) };
    let st = s.clone();
    let e2 = email.clone();
    let link = s
        .db
        .write(move |tx| -> Result<Option<String>, DbError> {
            let uid: Option<String> = tx
                .query_row(
                    "SELECT id FROM users WHERE email = ?1 AND email_verified_utc IS NOT NULL AND email_reset_allowed = 1 AND status = 'active'",
                    [&e2],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(uid) = uid else { return Ok(None) };
            let secret = crate::util::random_secret();
            let exp = crate::clock::fmt_utc(st.clock.now() + time::Duration::hours(1));
            tx.execute(
                "INSERT INTO auth_challenges (challenge, purpose, user_id, expires_utc) VALUES (?1, 'password_reset', ?2, ?3)",
                params![crate::util::secret_hash(&secret), uid, exp],
            )?;
            Ok(Some(format!("{}/reset-password#token={}", st.cfg.public_url, secret)))
        })
        .await?;
    if let Some(link) = link {
        let body = format!("A password reset was asked for your {} account.\n\nReset: {link}\n\nThe link works once, for an hour. If you didn't ask, ignore this.", s.app.name);
        crate::notify::send_capped_email(&s, &email, "Password reset", &body).await;
    }
    Ok(accepted)
}

/// A used reset revokes every session, token and trusted device (TS §10.7, rule 15).
async fn password_reset_confirm(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    rate(&s, &ctx, "reset")?;
    let b = json_object(&body)?;
    let token = b.get("token").and_then(Value::as_str).unwrap_or("").to_string();
    let pw = b.get("new_password").and_then(Value::as_str).unwrap_or("").to_string();
    if !super::password::acceptable(&pw) {
        return Err(ApiError::Validation("new_password".into()));
    }
    let hash = tokio::task::spawn_blocking(move || super::password::hash(&pw)).await.map_err(ApiError::internal)?;
    let now = s.now();
    s.db
        .write(move |tx| -> ApiResult<()> {
            let h = crate::util::secret_hash(&token);
            let uid: Option<String> = tx
                .query_row(
                    "SELECT user_id FROM auth_challenges WHERE challenge = ?1 AND purpose = 'password_reset' AND used_utc IS NULL AND expires_utc > ?2",
                    params![h, now],
                    |r| r.get(0),
                )
                .optional()?;
            let uid = uid.ok_or(ApiError::BadRequest("invalid token"))?;
            tx.execute("UPDATE auth_challenges SET used_utc = ?2 WHERE challenge = ?1", params![h, now])?;
            tx.execute("UPDATE users SET password_hash = ?2 WHERE id = ?1", params![uid, hash])?;
            tx.execute("DELETE FROM auth_tokens WHERE user_id = ?1", [&uid])?;
            tx.execute("DELETE FROM trusted_devices WHERE user_id = ?1", [&uid])?;
            Ok(())
        })
        .await?;
    Ok(Json(json!({"status": "ok"})).into_response())
}

async fn email_verify_confirm(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    rate(&s, &ctx, "reset")?;
    let b = json_object(&body)?;
    let token = b.get("token").and_then(Value::as_str).unwrap_or("").to_string();
    let now = s.now();
    s.db
        .write(move |tx| -> ApiResult<()> {
            let h = crate::util::secret_hash(&token);
            let row: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT c.user_id, u.pending_email FROM auth_challenges c JOIN users u ON u.id = c.user_id
                     WHERE c.challenge = ?1 AND c.purpose = 'email_verify' AND c.used_utc IS NULL AND c.expires_utc > ?2",
                    params![h, now],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let (uid, pending) = row.ok_or(ApiError::BadRequest("invalid token"))?;
            let pending = pending.ok_or(ApiError::BadRequest("invalid token"))?;
            let taken: bool = tx
                .query_row(
                    "SELECT 1 FROM users WHERE email = ?1 AND email_verified_utc IS NOT NULL AND id <> ?2",
                    params![pending, uid],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            if taken {
                return Err(ApiError::Conflict);
            }
            tx.execute("UPDATE auth_challenges SET used_utc = ?2 WHERE challenge = ?1", params![h, now])?;
            tx.execute(
                "UPDATE users SET email = ?2, email_verified_utc = ?3, pending_email = NULL WHERE id = ?1",
                params![uid, pending, now],
            )?;
            Ok(())
        })
        .await?;
    Ok(Json(json!({"status": "ok"})).into_response())
}

// ---- Device pairing (RFC 8628) ----

fn user_code() -> String {
    const ALPHA: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
    let r: [u8; 8] = rand::random();
    let mut s = String::new();
    for (i, b) in r.iter().enumerate() {
        if i == 4 {
            s.push('-');
        }
        s.push(ALPHA[(*b as usize) % ALPHA.len()] as char);
    }
    s
}

async fn device_authorize(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    rate(&s, &ctx, "pair")?;
    let b = opt_body(&body)?;
    let name = b.get("device_name").and_then(Value::as_str).unwrap_or("Device").trim().to_string();
    let kind = b.get("client_kind").and_then(Value::as_str).unwrap_or("mobile").to_string();
    if name.is_empty() || name.chars().count() > 100 || crate::util::has_controls(&name, false) {
        return Err(ApiError::Validation("device_name".into()));
    }
    if !["appletv", "roku", "mobile", "desktop"].contains(&kind.as_str()) {
        return Err(ApiError::Validation("client_kind".into()));
    }
    let code = user_code();
    let device_code = crate::util::random_secret();
    let now = s.clock.now();
    let (c2, dc2) = (code.clone(), crate::util::secret_hash(&device_code));
    s.db
        .write(move |tx| -> Result<(), DbError> {
            tx.execute(
                "INSERT INTO device_pairings (user_code, device_code_hash, device_name, client_kind, expires_utc, created_utc)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![c2, dc2, name, kind, crate::clock::fmt_utc(now + time::Duration::minutes(10)), crate::clock::fmt_utc(now)],
            )?;
            Ok(())
        })
        .await?;
    Ok(Json(json!({"user_code": code, "device_code": device_code, "interval": 5, "expires_in": 600,
        "verification_uri": format!("{}/pair", s.cfg.public_url)}))
    .into_response())
}

async fn device_approve(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let code = b.get("user_code").and_then(Value::as_str).unwrap_or("").trim().to_ascii_uppercase();
    let scopes = parse_scopes(b.get("scopes"), &["read", "draft", "write"], &["read"])?;
    let households = parse_households(&s, &caller, b.get("households")).await?;
    let now = s.now();
    let n = s
        .db
        .write(move |tx| -> Result<usize, DbError> {
            Ok(tx.execute(
                "UPDATE device_pairings SET status = 'approved', approved_user_id = ?2, approved_scopes_json = ?3, approved_household_ids_json = ?4
                 WHERE user_code = ?1 AND status = 'pending' AND expires_utc > ?5",
                params![code, caller.user_id, json!(scopes).to_string(), json!(households).to_string(), now],
            )?)
        })
        .await?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(Json(json!({"status": "ok"})).into_response())
}

async fn device_token(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    rate(&s, &ctx, "pair-poll")?;
    let b = json_object(&body)?;
    let dc = b.get("device_code").and_then(Value::as_str).unwrap_or("").to_string();
    let st = s.clone();
    let out = s
        .db
        .write(move |tx| -> ApiResult<Result<String, &'static str>> {
            let now = st.now();
            let h = crate::util::secret_hash(&dc);
            let row: Option<(String, String, String, Option<String>, Option<String>, Option<String>, String, i64)> = tx
                .query_row(
                    "SELECT user_code, status, device_name, approved_user_id, approved_scopes_json, approved_household_ids_json, expires_utc, failed_polls
                     FROM device_pairings WHERE device_code_hash = ?1",
                    [&h],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
                )
                .optional()?;
            let Some((code, status, name, uid, scopes, hh, exp, fails)) = row else { return Ok(Err("invalid_grant")) };
            if exp <= now || fails > 120 {
                tx.execute("UPDATE device_pairings SET status = 'expired' WHERE user_code = ?1", [&code])?;
                return Ok(Err("expired_token"));
            }
            match status.as_str() {
                "pending" => {
                    tx.execute("UPDATE device_pairings SET failed_polls = failed_polls + 1, last_poll_utc = ?2 WHERE user_code = ?1", params![code, now])?;
                    Ok(Err("authorization_pending"))
                }
                "approved" => {
                    let secret = crate::util::random_secret();
                    let tid = crate::util::new_id();
                    tx.execute(
                        "INSERT INTO auth_tokens (id, user_id, token_hash, kind, label, household_ids_json, scopes_json, created_utc)
                         VALUES (?1, ?2, ?3, 'device', ?4, ?5, ?6, ?7)",
                        params![tid, uid, crate::util::secret_hash(&secret), name, hh.unwrap_or_else(|| "[\"*\"]".into()), scopes.unwrap_or_else(|| "[\"read\"]".into()), now],
                    )?;
                    tx.execute("UPDATE device_pairings SET status = 'claimed', issued_token_id = ?2 WHERE user_code = ?1", params![code, tid])?;
                    Ok(Ok(secret))
                }
                _ => Ok(Err("expired_token")),
            }
        })
        .await?;
    match out {
        Ok(tok) => Ok(Json(json!({"access_token": tok, "token_type": "Bearer"})).into_response()),
        Err(e) => Ok((StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response()),
    }
}

// ---- Tokens ----

fn parse_scopes(v: Option<&Value>, allowed: &[&str], default: &[&str]) -> ApiResult<Vec<String>> {
    let list: Vec<String> = match v {
        None | Some(Value::Null) => default.iter().map(|s| s.to_string()).collect(),
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().map(str::to_string)).collect::<Option<Vec<_>>>().ok_or(ApiError::Validation("scopes".into()))?,
        _ => return Err(ApiError::Validation("scopes".into())),
    };
    if list.is_empty() || list.iter().any(|s| !allowed.contains(&s.as_str())) {
        return Err(ApiError::Validation("scopes".into()));
    }
    let mut l = list;
    l.sort();
    l.dedup();
    Ok(l)
}

/// The households a token may use: `["*"]` or slugs, each one the maker belongs to.
async fn parse_households(s: &State, caller: &super::Caller, v: Option<&Value>) -> ApiResult<Vec<String>> {
    let slugs: Vec<String> = match v {
        None | Some(Value::Null) => return Ok(vec!["*".into()]),
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().map(str::to_string)).collect::<Option<Vec<_>>>().ok_or(ApiError::Validation("households".into()))?,
        _ => return Err(ApiError::Validation("households".into())),
    };
    if slugs.iter().any(|s| s == "*") {
        return if slugs.len() == 1 { Ok(slugs) } else { Err(ApiError::Validation("households".into())) };
    }
    if slugs.is_empty() {
        return Err(ApiError::Validation("households".into()));
    }
    let c = caller.clone();
    s.db
        .read(move |tx| -> ApiResult<Vec<String>> {
            let mut ids = vec![];
            for slug in &slugs {
                let h = crate::accounts::household_tx(tx, &c, slug).map_err(|_| ApiError::Validation("households".into()))?;
                ids.push(h.id);
            }
            ids.sort();
            ids.dedup();
            Ok(ids)
        })
        .await
}

fn parse_visibilities(v: Option<&Value>) -> ApiResult<Vec<String>> {
    let list: Vec<String> = match v {
        None | Some(Value::Null) => vec!["household".into()],
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().map(str::to_string)).collect::<Option<Vec<_>>>().ok_or(ApiError::Validation("allowed_visibilities".into()))?,
        _ => return Err(ApiError::Validation("allowed_visibilities".into())),
    };
    if list.is_empty() || list.iter().any(|v| v != "private" && v != "household") {
        return Err(ApiError::Validation("allowed_visibilities".into()));
    }
    let mut l = list;
    l.sort();
    l.dedup();
    Ok(l)
}

fn allowed_scopes(kind: &str) -> Option<&'static [&'static str]> {
    match kind {
        "api" | "device" => Some(&["read", "draft", "write"]),
        "mcp" => Some(&["read", "draft"]),
        "peer_app" => Some(&["read", "backlink"]),
        _ => None,
    }
}

fn token_json(r: &rusqlite::Row<'_>, slugs: &std::collections::HashMap<String, String>) -> rusqlite::Result<Value> {
    let hh: Vec<String> = serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or_default();
    let hh: Vec<String> = hh.iter().map(|h| if h == "*" { "*".to_string() } else { slugs.get(h).cloned().unwrap_or_default() }).filter(|s| !s.is_empty()).collect();
    Ok(json!({
        "id": r.get::<_, String>(0)?, "kind": r.get::<_, String>(1)?, "label": r.get::<_, String>(2)?,
        "households": hh,
        "allowed_visibilities": serde_json::from_str::<Value>(&r.get::<_, String>(4)?).unwrap_or(json!([])),
        "scopes": serde_json::from_str::<Value>(&r.get::<_, String>(5)?).unwrap_or(json!([])),
        "expires_utc": r.get::<_, Option<String>>(6)?, "last_used_utc": r.get::<_, Option<String>>(7)?,
        "created_utc": r.get::<_, String>(8)?,
    }))
}

fn slug_map(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<std::collections::HashMap<String, String>> {
    let mut st = tx.prepare("SELECT id, slug FROM households")?;
    let m = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    Ok(m)
}

const TOKEN_COLS: &str = "id, kind, label, household_ids_json, allowed_visibilities_json, scopes_json, expires_utc, last_used_utc, created_utc";

async fn list_tokens(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let rows = s
        .db
        .read(move |tx| -> Result<Vec<Value>, DbError> {
            let slugs = slug_map(tx)?;
            let mut st = tx.prepare(&format!(
                "SELECT {TOKEN_COLS} FROM auth_tokens WHERE user_id = ?1 AND kind <> 'session' ORDER BY created_utc DESC"
            ))?;
            let rows = st.query_map([&caller.user_id], |r| token_json(r, &slugs))?.collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;
    Ok(Json(json!({"tokens": rows})).into_response())
}

async fn mint_token(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let kind = b.get("kind").and_then(Value::as_str).unwrap_or("").to_string();
    let allowed = allowed_scopes(&kind).filter(|_| kind != "device").ok_or(ApiError::Validation("kind".into()))?;
    let label = b.get("label").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if label.is_empty() || label.chars().count() > 100 || crate::util::has_controls(&label, false) {
        return Err(ApiError::Validation("label".into()));
    }
    let scopes = parse_scopes(b.get("scopes"), allowed, &["read"])?;
    let vis = parse_visibilities(b.get("allowed_visibilities"))?;
    let hh = parse_households(&s, &caller, b.get("households")).await?;
    let expires = match b.get("expires_utc") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) if crate::clock::parse_utc(t).map(|e| e > s.clock.now()).unwrap_or(false) => {
            Some(crate::clock::fmt_utc(crate::clock::parse_utc(t).expect("checked")))
        }
        _ => return Err(ApiError::Validation("expires_utc".into())),
    };
    let secret = crate::util::random_secret();
    let id = crate::util::new_id();
    let now = s.now();
    let (i2, s2) = (id.clone(), crate::util::secret_hash(&secret));
    let row = s
        .db
        .write(move |tx| -> Result<Value, DbError> {
            tx.execute(
                "INSERT INTO auth_tokens (id, user_id, token_hash, kind, label, household_ids_json, allowed_visibilities_json, scopes_json, expires_utc, created_utc, created_by_token_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![i2, caller.user_id, s2, kind, label, json!(hh).to_string(), json!(vis).to_string(), json!(scopes).to_string(), expires, now, caller.token_id],
            )?;
            let slugs = slug_map(tx)?;
            Ok(tx.query_row(&format!("SELECT {TOKEN_COLS} FROM auth_tokens WHERE id = ?1"), [&i2], |r| token_json(r, &slugs))?)
        })
        .await?;
    let mut row = row;
    row["token"] = json!(secret);
    Ok((StatusCode::CREATED, Json(row)).into_response())
}

/// Edit a token's label and access (TS §11.9). Never broader than its kind allows or the maker has.
async fn edit_token(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let (c2, i2) = (caller.clone(), id.clone());
    let kind: String = s
        .db
        .read(move |tx| -> ApiResult<String> {
            let k: Option<String> = tx
                .query_row("SELECT kind FROM auth_tokens WHERE id = ?1 AND user_id = ?2 AND kind <> 'session'", params![i2, c2.user_id], |r| r.get(0))
                .optional()?;
            k.ok_or(ApiError::NotFound)
        })
        .await?;
    let allowed = allowed_scopes(&kind).ok_or(ApiError::NotFound)?;
    let label = match b.get("label") {
        None => None,
        Some(Value::String(l)) if !l.trim().is_empty() && l.chars().count() <= 100 && !crate::util::has_controls(l, false) => Some(l.trim().to_string()),
        _ => return Err(ApiError::Validation("label".into())),
    };
    let scopes = if b.contains_key("scopes") { Some(parse_scopes(b.get("scopes"), allowed, &["read"])?) } else { None };
    let vis = if b.contains_key("allowed_visibilities") { Some(parse_visibilities(b.get("allowed_visibilities"))?) } else { None };
    let hh = if b.contains_key("households") { Some(parse_households(&s, &caller, b.get("households")).await?) } else { None };
    let row = s
        .db
        .write(move |tx| -> Result<Value, DbError> {
            if let Some(l) = label {
                tx.execute("UPDATE auth_tokens SET label = ?2 WHERE id = ?1", params![id, l])?;
            }
            if let Some(sc) = scopes {
                tx.execute("UPDATE auth_tokens SET scopes_json = ?2 WHERE id = ?1", params![id, json!(sc).to_string()])?;
            }
            if let Some(v) = vis {
                tx.execute("UPDATE auth_tokens SET allowed_visibilities_json = ?2 WHERE id = ?1", params![id, json!(v).to_string()])?;
            }
            if let Some(h) = hh {
                tx.execute("UPDATE auth_tokens SET household_ids_json = ?2 WHERE id = ?1", params![id, json!(h).to_string()])?;
            }
            let slugs = slug_map(tx)?;
            Ok(tx.query_row(&format!("SELECT {TOKEN_COLS} FROM auth_tokens WHERE id = ?1"), [&id], |r| token_json(r, &slugs))?)
        })
        .await?;
    Ok(Json(row).into_response())
}

async fn revoke_token(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(id): Path<String>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let n = s
        .db
        .write(move |tx| -> Result<usize, DbError> {
            Ok(tx.execute("DELETE FROM auth_tokens WHERE id = ?1 AND user_id = ?2 AND kind <> 'session'", params![id, caller.user_id])?)
        })
        .await?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---- The person's own account ----

async fn get_profile(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let v = s
        .db
        .read(move |tx| -> Result<Value, DbError> {
            Ok(tx.query_row(
                "SELECT id, username, display_name, email, email_verified_utc, pending_email, email_reset_allowed, password_hash IS NOT NULL, role, created_utc
                 FROM users WHERE id = ?1",
                [&caller.user_id],
                |r| {
                    Ok(json!({"id": r.get::<_, String>(0)?, "username": r.get::<_, String>(1)?, "display_name": r.get::<_, String>(2)?,
                        "email": r.get::<_, Option<String>>(3)?, "email_verified": r.get::<_, Option<String>>(4)?.is_some(),
                        "pending_email": r.get::<_, Option<String>>(5)?, "email_reset_allowed": r.get::<_, i64>(6)? == 1,
                        "has_password": r.get::<_, bool>(7)?, "role": r.get::<_, String>(8)?, "created_utc": r.get::<_, String>(9)?}))
                },
            )?)
        })
        .await?;
    Ok(Json(v).into_response())
}

/// Display name needs nothing more; email, `email_reset_allowed` and the password need a step-up
/// and revoke every other session and trusted device (B §5).
async fn patch_profile(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    for k in b.keys() {
        if !["display_name", "email", "email_reset_allowed", "password", "current_password"].contains(&k.as_str()) {
            return Err(ApiError::Validation(format!("{k} can't be changed")));
        }
    }
    let display = match b.get("display_name") {
        None => None,
        Some(Value::String(d)) if !d.trim().is_empty() && d.chars().count() <= 200 && !crate::util::has_controls(d, false) => Some(d.trim().to_string()),
        _ => return Err(ApiError::Validation("display_name".into())),
    };
    let email = match b.get("email") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(e)) => Some(Some(normalize_email(e).ok_or(ApiError::Validation("email".into()))?)),
        _ => return Err(ApiError::Validation("email".into())),
    };
    let reset_allowed = match b.get("email_reset_allowed") {
        None => None,
        Some(Value::Bool(v)) => Some(*v),
        _ => return Err(ApiError::Validation("email_reset_allowed".into())),
    };
    let password = match b.get("password") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(p)) if super::password::acceptable(p) => Some(Some(p.clone())),
        _ => return Err(ApiError::Validation("password".into())),
    };
    let credential_change = email.is_some() || reset_allowed.is_some() || password.is_some();
    if credential_change {
        super::step_up(&s, &ctx, &b, &caller.user_id).await?;
    }
    let pw_hash = match password {
        Some(Some(p)) => Some(Some(tokio::task::spawn_blocking(move || super::password::hash(&p)).await.map_err(ApiError::internal)?)),
        Some(None) => Some(None),
        None => None,
    };
    let st = s.clone();
    let verify_link = s
        .db
        .write(move |tx| -> ApiResult<Option<(String, String)>> {
            let uid = &caller.user_id;
            if let Some(d) = display {
                tx.execute("UPDATE users SET display_name = ?2 WHERE id = ?1", params![uid, d])?;
            }
            if let Some(r) = reset_allowed {
                tx.execute("UPDATE users SET email_reset_allowed = ?2 WHERE id = ?1", params![uid, r as i64])?;
            }
            if let Some(h) = pw_hash {
                tx.execute("UPDATE users SET password_hash = ?2 WHERE id = ?1", params![uid, h]).map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(_, _) => ApiError::Conflict,
                    e => ApiError::from(e),
                })?;
            }
            let mut link = None;
            if let Some(e) = email {
                match e {
                    None => {
                        tx.execute("UPDATE users SET email = NULL, email_verified_utc = NULL, pending_email = NULL WHERE id = ?1", [uid])?;
                    }
                    Some(addr) => {
                        tx.execute("UPDATE users SET pending_email = ?2 WHERE id = ?1", params![uid, addr])?;
                        let secret = crate::util::random_secret();
                        let exp = crate::clock::fmt_utc(st.clock.now() + time::Duration::days(1));
                        tx.execute(
                            "INSERT INTO auth_challenges (challenge, purpose, user_id, expires_utc) VALUES (?1, 'email_verify', ?2, ?3)",
                            params![crate::util::secret_hash(&secret), uid, exp],
                        )?;
                        link = Some((addr, format!("{}/verify-email#token={}", st.cfg.public_url, secret)));
                    }
                }
            }
            if credential_change {
                super::revoke_all_but(tx, uid, caller.token_id.as_deref(), caller.trusted_device_id.as_deref())?;
            }
            Ok(link)
        })
        .await?;
    if let Some((addr, link)) = verify_link {
        let body = format!("Confirm this address for your {} account:\n\n{link}\n\nThe link works for a day.", s.app.name);
        crate::notify::send_capped_email(&s, &addr, "Confirm your email", &body).await;
    }
    Ok(Json(json!({"status": "ok"})).into_response())
}

async fn list_keys(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let rows = s
        .db
        .read(move |tx| -> Result<Vec<Value>, DbError> {
            let mut st = tx.prepare("SELECT pubkey, label, added_utc, last_used_utc FROM user_nostr_keys WHERE user_id = ?1 ORDER BY added_utc")?;
            let rows = st
                .query_map([&caller.user_id], |r| {
                    let pk: String = r.get(0)?;
                    let npub = nostr::PublicKey::from_hex(&pk).ok().and_then(|p| nostr::ToBech32::to_bech32(&p).ok());
                    Ok(json!({"pubkey": pk, "npub": npub, "label": r.get::<_, String>(1)?, "added_utc": r.get::<_, String>(2)?,
                        "last_used_utc": r.get::<_, Option<String>>(3)?}))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;
    Ok(Json(json!({"keys": rows})).into_response())
}

/// `{event, label}`: the new key signs an `add_key` challenge (proving it), and an existing
/// credential gives the step-up. A key on another account is `409`.
async fn add_key(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let ev = match b.get("event") {
        Some(Value::Object(m)) => Value::Object(m.clone()).to_string(),
        Some(Value::String(t)) => t.clone(),
        _ => return Err(ApiError::BadRequest(crate::error::bad::BODY)),
    };
    let label = b.get("label").and_then(Value::as_str).unwrap_or("Nostr key").trim().to_string();
    if label.is_empty() || label.chars().count() > 100 || crate::util::has_controls(&label, false) {
        return Err(ApiError::Validation("label".into()));
    }
    // The step-up comes first, from what the account already had.
    super::step_up(&s, &ctx, &b, &caller.user_id).await?;
    let url = format!("{}/api/v1/me/nostr-keys", s.cfg.public_url);
    let v = nip98::verify_json(&ev, &nip98::Expect { url: &url, method: "POST", now: s.clock.unix(), window: 60, not_before: None })
        .map_err(|_| ApiError::Validation("event".into()))?;
    let ch = v.challenge.clone().ok_or(ApiError::Validation("event".into()))?;
    let now = s.now();
    let pk = v.pubkey.clone();
    s.db
        .write(move |tx| -> ApiResult<()> {
            let n = tx.execute(
                "UPDATE auth_challenges SET used_utc = ?3 WHERE challenge = ?1 AND purpose = 'add_key' AND user_id = ?2 AND used_utc IS NULL AND expires_utc > ?3",
                params![ch, caller.user_id, now],
            )?;
            if n != 1 {
                return Err(ApiError::Validation("event".into()));
            }
            let taken: bool = tx.query_row("SELECT 1 FROM user_nostr_keys WHERE pubkey = ?1", [&pk], |_| Ok(true)).optional()?.unwrap_or(false);
            if taken {
                return Err(ApiError::Conflict);
            }
            tx.execute(
                "INSERT INTO user_nostr_keys (pubkey, user_id, label, added_utc) VALUES (?1, ?2, ?3, ?4)",
                params![pk, caller.user_id, label, now],
            )?;
            Ok(())
        })
        .await?;
    Ok((StatusCode::CREATED, Json(json!({"pubkey": v.pubkey}))).into_response())
}

/// Removing a key ends every session it started; the last way in can't be removed (`409`).
async fn remove_key(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path(pubkey): Path<String>,
    body: Bytes,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = opt_body(&body)?;
    let pk = nip98::normalize_pubkey(&pubkey).ok_or(ApiError::NotFound)?;
    super::step_up(&s, &ctx, &b, &caller.user_id).await?;
    s.db
        .write(move |tx| -> ApiResult<()> {
            let mine: bool = tx
                .query_row("SELECT 1 FROM user_nostr_keys WHERE pubkey = ?1 AND user_id = ?2", params![pk, caller.user_id], |_| Ok(true))
                .optional()?
                .unwrap_or(false);
            if !mine {
                return Err(ApiError::NotFound);
            }
            tx.execute("DELETE FROM user_nostr_keys WHERE pubkey = ?1", [&pk]).map_err(|e| match e {
                rusqlite::Error::SqliteFailure(_, _) => ApiError::Conflict,
                e => ApiError::from(e),
            })?;
            // Its sessions end, the acting one included if it started it; and its minted tokens.
            tx.execute(
                "DELETE FROM auth_tokens WHERE created_by_token_id IN (SELECT id FROM auth_tokens WHERE user_id = ?1 AND signed_in_with_pubkey = ?2)",
                params![caller.user_id, pk],
            )?;
            tx.execute("DELETE FROM auth_tokens WHERE user_id = ?1 AND signed_in_with_pubkey = ?2", params![caller.user_id, pk])?;
            tx.execute(
                "DELETE FROM trusted_devices WHERE user_id = ?1 AND id IS NOT ?2",
                params![caller.user_id, caller.trusted_device_id],
            )?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn list_devices(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let rows = s
        .db
        .read(move |tx| -> Result<Vec<Value>, DbError> {
            let mut st = tx.prepare("SELECT id, label, created_utc, last_used_utc, expires_utc FROM trusted_devices WHERE user_id = ?1 ORDER BY last_used_utc DESC")?;
            let rows = st
                .query_map([&caller.user_id], |r| {
                    Ok(json!({"id": r.get::<_, String>(0)?, "label": r.get::<_, String>(1)?, "created_utc": r.get::<_, String>(2)?,
                        "last_used_utc": r.get::<_, String>(3)?, "expires_utc": r.get::<_, String>(4)?}))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;
    Ok(Json(json!({"devices": rows})).into_response())
}

async fn revoke_device(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(id): Path<String>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let n = s
        .db
        .write(move |tx| -> Result<usize, DbError> {
            Ok(tx.execute("DELETE FROM trusted_devices WHERE id = ?1 AND user_id = ?2", params![id, caller.user_id])?)
        })
        .await?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

