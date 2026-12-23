//! Notification channels and delivery (B §10; TS §7, §10.4, §10.7).
//!
//! Channels: `email`, `nostr_dm` (NIP-17 from the server's own key), `shoutrrr` (telegram,
//! discord, pushover, slack only) and `webhook` (ntfy, gotify, matrix and plain webhooks, sent
//! through the outbound client). A channel counts only after a confirmed test. The only error
//! text a person sees is `delivery failed`. Messages never carry record content.

use std::sync::{Arc, RwLock};

use axum::body::Bytes;
use axum::extract::{Path, State as AxState};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};

use crate::config::SmtpConfig;
use crate::db::DbError;
use crate::error::{ApiError, ApiResult};
use crate::jobs::{JobCtx, JobError};
use crate::outbound::DELIVERY_FAILED;
use crate::routes::{json_object, Access, Ctx, RouteTable};
use crate::secrets::channel_ad;
use crate::server::State;

pub type SendFn = Arc<dyn Fn(&str, &str, &str) -> Result<(), String> + Send + Sync>;

/// Email: SMTP from config, or a replacement set by tests (TS §10.8 `SetMailer`).
pub struct Mailer {
    smtp: Option<SmtpConfig>,
    replacement: RwLock<Option<SendFn>>,
}

impl Mailer {
    pub fn new(smtp: Option<SmtpConfig>) -> Self {
        Mailer { smtp, replacement: RwLock::new(None) }
    }

    pub fn set_for_test(&self, f: SendFn) {
        *self.replacement.write().unwrap() = Some(f);
    }

    pub fn configured(&self) -> bool {
        self.smtp.is_some() || self.replacement.read().unwrap().is_some()
    }

    pub async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), String> {
        let rep = self.replacement.read().unwrap().clone();
        if let Some(f) = rep {
            return f(to, subject, body);
        }
        let Some(cfg) = self.smtp.clone() else { return Err("email is not configured".into()) };
        use lettre::message::Mailbox;
        use lettre::transport::smtp::authentication::Credentials;
        use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
        let from: Mailbox = cfg.from.parse().map_err(|e| format!("from: {e}"))?;
        let to: Mailbox = to.parse().map_err(|e| format!("to: {e}"))?;
        let msg = Message::builder().from(from).to(to).subject(subject).body(body.to_string()).map_err(|e| e.to_string())?;
        let mut b = match cfg.security.as_str() {
            "tls" => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host).map_err(|e| e.to_string())?,
            "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.host),
            _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host).map_err(|e| e.to_string())?,
        }
        .port(cfg.port)
        .timeout(Some(std::time::Duration::from_secs(20)));
        if let (Some(u), Some(p)) = (cfg.username, cfg.password) {
            b = b.credentials(Credentials::new(u, p));
        }
        b.build().send(msg).await.map(|_| ()).map_err(|e| e.to_string())
    }
}

/// Send an email unless the address already had 3 this hour (resets, verifications and channel
/// tests together, TS §10.7). Nothing about the outcome reaches the requester.
pub async fn send_capped_email(s: &State, to: &str, subject: &str, body: &str) -> bool {
    let h = crate::util::sha256_hex(to.to_ascii_lowercase().as_bytes());
    let now_t = s.clock.now();
    let now = crate::clock::fmt_utc(now_t);
    let hour_ago = crate::clock::fmt_utc(now_t - time::Duration::hours(1));
    let allowed = s
        .db
        .write(move |tx| -> Result<bool, DbError> {
            let n: i64 = tx.query_row("SELECT count(*) FROM email_sends WHERE address_hash = ?1 AND sent_utc > ?2", params![h, hour_ago], |r| r.get(0))?;
            if n >= 3 {
                return Ok(false);
            }
            tx.execute("INSERT INTO email_sends (address_hash, sent_utc) VALUES (?1, ?2)", params![h, now])?;
            Ok(true)
        })
        .await
        .unwrap_or(false);
    if !allowed {
        return false;
    }
    match s.mailer.send(to, subject, body).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(target: "notify", "email send failed: {e}");
            false
        }
    }
}

// ---- Events ----

pub const BACKUP_FAILURE: &str = "backup_failure";

/// Queue a notification of `event` to `user_id`. `dedupe` makes it once per (event, key, person):
/// the same event is never sent twice.
pub fn emit(tx: &Transaction<'_>, s: &State, user_id: &str, event: &str, dedupe: &str, message: &str) -> rusqlite::Result<()> {
    let key = format!("notify:{event}:{dedupe}:{user_id}");
    if crate::jobs::exists(tx, &key)? {
        return Ok(());
    }
    crate::jobs::enqueue(tx, &s.now(), "notify", Some(&key), &json!({"user_id": user_id, "event": event, "dedupe": key, "message": message}), None)?;
    Ok(())
}

/// Every admin gets server events (backup failures).
pub fn emit_admins(tx: &Transaction<'_>, s: &State, event: &str, dedupe: &str, message: &str) -> rusqlite::Result<()> {
    let mut st = tx.prepare("SELECT id FROM users WHERE role = 'admin' AND status = 'active'")?;
    let ids: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    for id in ids {
        emit(tx, s, &id, event, dedupe, message)?;
    }
    Ok(())
}

pub async fn notify_job(ctx: JobCtx) -> Result<(), JobError> {
    let s = ctx.state.clone();
    let user = ctx.payload["user_id"].as_str().unwrap_or("").to_string();
    let event = ctx.payload["event"].as_str().unwrap_or("").to_string();
    let dedupe = ctx.payload["dedupe"].as_str().unwrap_or("").to_string();
    let message = ctx.payload["message"].as_str().unwrap_or("").to_string();
    let (u2, d2) = (user.clone(), dedupe.clone());
    let channels = s
        .db
        .read(move |tx| -> Result<Vec<(String, String, Vec<u8>, String)>, DbError> {
            let mut st = tx.prepare(
                "SELECT c.id, c.kind, c.config_encrypted, c.events_json FROM notification_channels c
                 WHERE c.user_id = ?1 AND c.enabled = 1 AND c.verified_utc IS NOT NULL
                 AND NOT EXISTS (SELECT 1 FROM notifications_sent n WHERE n.dedupe_key = ?2 AND n.channel_id = c.id)",
            )?;
            let v = st.query_map(params![u2, d2], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<Result<_, _>>()?;
            Ok(v)
        })
        .await
        .map_err(|e| JobError::Transient(e.to_string()))?;
    let mut failed = false;
    for (id, kind, blob, events) in channels {
        let evs: Vec<String> = serde_json::from_str(&events).unwrap_or_default();
        if !evs.iter().any(|e| e == &event) {
            continue;
        }
        let Some(cfg) = s.secrets.open(&channel_ad(&id, &user, &kind), &blob).and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else {
            continue;
        };
        let res = deliver(&s, &kind, &cfg, &format!("{} notice", s.app.name), &message).await;
        let (id2, d3, now) = (id.clone(), dedupe.clone(), s.now());
        let ok = res.is_ok();
        failed |= !ok;
        let _ = s
            .db
            .write(move |tx| -> Result<(), DbError> {
                if ok {
                    tx.execute(
                        "INSERT OR IGNORE INTO notifications_sent (dedupe_key, channel_id, sent_utc) VALUES (?1, ?2, ?3)",
                        params![d3, id2, now],
                    )?;
                    tx.execute("UPDATE notification_channels SET last_success_utc = ?2, last_error = NULL WHERE id = ?1", params![id2, now])?;
                } else {
                    tx.execute("UPDATE notification_channels SET last_error = ?2 WHERE id = ?1", params![id2, DELIVERY_FAILED])?;
                }
                Ok(())
            })
            .await;
    }
    if failed {
        // Channels that worked are recorded; a retry sends only to the rest.
        return Err(JobError::Transient("a channel failed".into()));
    }
    Ok(())
}

/// Send one message. Remote errors go to the log only.
pub async fn deliver(s: &State, kind: &str, cfg: &Value, subject: &str, message: &str) -> Result<(), &'static str> {
    match kind {
        "email" => {
            let to = cfg["address"].as_str().ok_or(DELIVERY_FAILED)?;
            if send_capped_email(s, to, subject, message).await {
                Ok(())
            } else {
                Err(DELIVERY_FAILED)
            }
        }
        "webhook" => {
            let url = cfg["url"].as_str().ok_or(DELIVERY_FAILED)?;
            s.outbound.post_json_user(url, &json!({"title": subject, "message": message}), &[]).await
        }
        "shoutrrr" => {
            let url = cfg["url"].as_str().ok_or(DELIVERY_FAILED)?;
            let (target, body) = shoutrrr_request(url, subject, message).ok_or(DELIVERY_FAILED)?;
            s.outbound.post_json_user(&target, &body, &[]).await
        }
        "nostr_dm" => {
            let to = cfg["pubkey"].as_str().ok_or(DELIVERY_FAILED)?;
            let relays: Vec<String> = cfg["relays"].as_array().map(|a| a.iter().filter_map(|r| r.as_str().map(str::to_string)).collect()).unwrap_or_default();
            send_nostr_dm(s, to, &relays, message).await
        }
        _ => Err(DELIVERY_FAILED),
    }
}

/// The shoutrrr services whose host is fixed by the vendor, as an HTTPS request.
fn shoutrrr_request(url: &str, subject: &str, message: &str) -> Option<(String, Value)> {
    let u = url::Url::parse(url).ok()?;
    let text = format!("{subject}: {message}");
    match u.scheme() {
        // telegram://<token>@telegram?chats=<chat>
        "telegram" => {
            let token = u.username();
            let chat = u.query_pairs().find(|(k, _)| k == "chats").map(|(_, v)| v.split(',').next().unwrap_or("").to_string())?;
            (!token.is_empty() && !chat.is_empty()).then(|| {
                (format!("https://api.telegram.org/bot{token}:{}/sendMessage", u.password().unwrap_or("")), json!({"chat_id": chat, "text": text}))
            })
        }
        // discord://<token>@<webhook id>
        "discord" => {
            let token = u.username();
            let id = u.host_str()?;
            (!token.is_empty()).then(|| (format!("https://discord.com/api/webhooks/{id}/{token}"), json!({"content": text})))
        }
        // pushover://shoutrrr:<api token>@<user key>/
        "pushover" => {
            let token = u.password()?;
            let user = u.host_str()?;
            Some(("https://api.pushover.net/1/messages.json".into(), json!({"token": token, "user": user, "title": subject, "message": message})))
        }
        // slack://hook:<a>-<b>-<c>@webhook  or slack://<a>/<b>/<c>
        "slack" => {
            let path: Vec<String> = std::iter::once(u.host_str().unwrap_or("").to_string())
                .chain(u.path_segments().map(|s| s.map(str::to_string).collect::<Vec<_>>()).unwrap_or_default())
                .filter(|p| !p.is_empty())
                .collect();
            if path.len() == 3 {
                Some((format!("https://hooks.slack.com/services/{}", path.join("/")), json!({"text": text})))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn shoutrrr_ok(url: &str) -> bool {
    url::Url::parse(url).map(|u| ["telegram", "discord", "pushover", "slack"].contains(&u.scheme())).unwrap_or(false)
        && shoutrrr_request(url, "", "").is_some()
}

/// The server's own Nostr key (`secrets/nostr.key`), made on first use.
pub fn server_nostr_keys(s: &State) -> Option<nostr::Keys> {
    let dir = s.data.as_ref()?.secrets();
    let p = dir.join("nostr.key");
    if !p.exists() {
        let k = nostr::Keys::generate();
        let hex = k.secret_key().to_secret_hex();
        crate::data::atomic_write(&p, hex.as_bytes(), 0o600).ok()?;
    }
    let text = std::fs::read_to_string(&p).ok()?;
    nostr::Keys::parse(text.trim()).ok()
}

/// NIP-17: a gift-wrapped private message from the server's key, sent to the person's relays.
/// A relay URL is one the person typed: never local, except the relay this server was set up with.
async fn send_nostr_dm(s: &State, to_hex: &str, relays: &[String], message: &str) -> Result<(), &'static str> {
    use nostr::JsonUtil;
    let keys = server_nostr_keys(s).ok_or(DELIVERY_FAILED)?;
    let to = nostr::PublicKey::from_hex(to_hex).map_err(|_| DELIVERY_FAILED)?;
    let ev = nostr::EventBuilder::private_msg(&keys, to, message, []).await.map_err(|_| DELIVERY_FAILED)?;
    let msg = json!(["EVENT", serde_json::from_str::<Value>(&ev.as_json()).map_err(|_| DELIVERY_FAILED)?]).to_string();
    let mut any = false;
    for r in relays.iter().take(5) {
        let own = s.cfg.nostr_relay.as_deref() == Some(r.as_str());
        if publish_ws(r, &msg, own).await.is_ok() {
            any = true;
        }
    }
    if any {
        Ok(())
    } else {
        Err(DELIVERY_FAILED)
    }
}

/// `own`: the relay beside this server, the only one that may be local. A relay that refuses the
/// event counts as a failure.
async fn publish_ws(relay: &str, msg: &str, own: bool) -> Result<(), ()> {
    use futures_util::SinkExt;
    let u = url::Url::parse(relay).map_err(|_| ())?;
    if u.scheme() != "wss" && u.scheme() != "ws" {
        return Err(());
    }
    let host = u.host_str().ok_or(())?.to_string();
    let port = u.port_or_known_default().ok_or(())?;
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port)).await.map_err(|_| ())?.collect();
    let addr = addrs.into_iter().find(|a| own || crate::outbound::ip_allowed(a.ip())).ok_or(())?;
    let fut = async {
        let tcp = tokio::net::TcpStream::connect(addr).await.map_err(|_| ())?;
        let (mut ws, _) = tokio_tungstenite::client_async_tls(relay, tcp).await.map_err(|_| ())?;
        ws.send(tokio_tungstenite::tungstenite::Message::Text(msg.to_string().into())).await.map_err(|_| ())?;
        // Wait briefly for the relay's OK; the message is sent either way.
        let mut refused = false;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Some(Ok(m)) = futures_util::StreamExt::next(&mut ws).await {
                let v: Value = m.to_text().ok().and_then(|t| serde_json::from_str(t).ok()).unwrap_or_default();
                if v[0] == "OK" {
                    refused = v[2] == false;
                    break;
                }
            }
        })
        .await;
        let _ = ws.close(None).await;
        if refused { Err(()) } else { Ok(()) }
    };
    tokio::time::timeout(std::time::Duration::from_secs(15), fut).await.map_err(|_| ())?
}

// ---- Routes ----

pub fn register(t: &mut RouteTable) {
    t.add(Method::GET, "/me/notifications/channels", Access::Session, list_route);
    t.add(Method::POST, "/me/notifications/channels", Access::Session, create_route);
    t.add(Method::PATCH, "/me/notifications/channels/{id}", Access::Session, patch_route);
    t.add(Method::DELETE, "/me/notifications/channels/{id}", Access::Session, delete_route);
    t.add(Method::POST, "/me/notifications/channels/{id}/test", Access::Session, test_route);
    t.add(Method::POST, "/me/notifications/channels/{id}/verify", Access::Session, verify_route);
    t.add(Method::GET, "/notifications/nostr-sender", Access::Session, sender_route);
}

fn events_known(s: &State) -> Vec<&'static str> {
    let mut v = vec![BACKUP_FAILURE];
    v.extend(s.app.events.iter().copied());
    v
}

fn channel_json(s: &State, r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let id: String = r.get(0)?;
    let user: String = r.get(1)?;
    let kind: String = r.get(2)?;
    let blob: Vec<u8> = r.get(4)?;
    let readable = s.secrets.open(&channel_ad(&id, &user, &kind), &blob).is_some();
    Ok(json!({
        "id": id, "kind": kind, "label": r.get::<_, String>(3)?,
        "events": serde_json::from_str::<Value>(&r.get::<_, String>(5)?).unwrap_or(json!([])),
        "enabled": r.get::<_, i64>(6)? == 1, "verified": r.get::<_, Option<String>>(7)?.is_some(),
        "needs_reentry": !readable, "last_success_utc": r.get::<_, Option<String>>(8)?,
        "last_error": r.get::<_, Option<String>>(9)?, "created_utc": r.get::<_, String>(10)?,
    }))
}

const CH_COLS: &str = "id, user_id, kind, label, config_encrypted, events_json, enabled, verified_utc, last_success_utc, last_error, created_utc";

async fn list_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let st = s.clone();
    let rows = s
        .db
        .read(move |tx| -> Result<Vec<Value>, DbError> {
            let mut q = tx.prepare(&format!("SELECT {CH_COLS} FROM notification_channels WHERE user_id = ?1 ORDER BY created_utc"))?;
            let v = q.query_map([&caller.user_id], |r| channel_json(&st, r))?.collect::<Result<_, _>>()?;
            Ok(v)
        })
        .await?;
    Ok(Json(json!({"channels": rows, "events": events_known(&s)})).into_response())
}

fn parse_events(s: &State, v: Option<&Value>) -> ApiResult<Vec<String>> {
    let known = events_known(s);
    match v {
        None | Some(Value::Null) => Ok(known.iter().map(|e| e.to_string()).collect()),
        Some(Value::Array(a)) => {
            let mut out = vec![];
            for e in a {
                let e = e.as_str().ok_or(ApiError::Validation("events".into()))?;
                if !known.contains(&e) {
                    return Err(ApiError::Validation("events".into()));
                }
                if !out.iter().any(|x: &String| x == e) {
                    out.push(e.to_string());
                }
            }
            Ok(out)
        }
        _ => Err(ApiError::Validation("events".into())),
    }
}

fn parse_config(kind: &str, v: Option<&Value>) -> ApiResult<Value> {
    let bad = || ApiError::Validation("config".into());
    let c = v.and_then(Value::as_object).ok_or_else(bad)?;
    match kind {
        "email" => {
            let a = c.get("address").and_then(Value::as_str).and_then(crate::accounts::normalize_email).ok_or_else(bad)?;
            Ok(json!({"address": a}))
        }
        "nostr_dm" => {
            let pk = c.get("npub").or_else(|| c.get("pubkey")).and_then(Value::as_str).and_then(crate::auth::nip98::normalize_pubkey).ok_or_else(bad)?;
            let relays: Vec<String> = c
                .get("relays")
                .and_then(Value::as_array)
                .ok_or_else(bad)?
                .iter()
                .map(|r| r.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(bad)?;
            if relays.is_empty() || relays.len() > 5 || relays.iter().any(|r| !(r.starts_with("wss://") || r.starts_with("ws://")) || r.len() > 300) {
                return Err(bad());
            }
            Ok(json!({"pubkey": pk, "relays": relays}))
        }
        "shoutrrr" => {
            let u = c.get("url").and_then(Value::as_str).ok_or_else(bad)?;
            if !shoutrrr_ok(u) {
                return Err(bad());
            }
            Ok(json!({"url": u}))
        }
        "webhook" => {
            let u = c.get("url").and_then(Value::as_str).ok_or_else(bad)?;
            let parsed = url::Url::parse(u).map_err(|_| bad())?;
            if parsed.scheme() != "https" && parsed.scheme() != "http" || u.len() > 2000 {
                return Err(bad());
            }
            Ok(json!({"url": u}))
        }
        _ => Err(ApiError::Validation("kind".into())),
    }
}

/// A test message carries a six-digit code the person types back to verify the channel.
async fn send_test(s: &State, id: &str, user: &str) -> ApiResult<()> {
    let code = format!("{:06}", rand::random::<u32>() % 1_000_000);
    let (i2, u2) = (id.to_string(), user.to_string());
    let code_hash = crate::util::sha256_hex(format!("{id}|{code}").as_bytes());
    let row = s
        .db
        .write(move |tx| -> Result<Option<(String, Vec<u8>)>, DbError> {
            let r: Option<(String, Vec<u8>)> = tx
                .query_row("SELECT kind, config_encrypted FROM notification_channels WHERE id = ?1 AND user_id = ?2", params![i2, u2], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            if r.is_some() {
                tx.execute("DELETE FROM auth_challenges WHERE purpose = 'email_verify' AND pubkey IS NULL AND invitation_id IS NULL AND challenge LIKE 'ch:' || ?1 || ':%'", [&i2])?;
            }
            Ok(r)
        })
        .await?;
    let (kind, blob) = row.ok_or(ApiError::NotFound)?;
    let cfg: Value = s.secrets.open(&channel_ad(id, user, &kind), &blob).and_then(|b| serde_json::from_slice(&b).ok()).ok_or(ApiError::Validation("config".into()))?;
    let msg = format!("Your {} confirmation code is {code}.", s.app.name);
    let res = deliver(s, &kind, &cfg, &format!("{} test", s.app.name), &msg).await;
    let (i3, u3, now) = (id.to_string(), user.to_string(), s.now());
    let exp = crate::clock::fmt_utc(s.clock.now() + time::Duration::hours(1));
    let ok = res.is_ok();
    s.db
        .write(move |tx| -> Result<(), DbError> {
            if ok {
                tx.execute(
                    "INSERT INTO auth_challenges (challenge, purpose, user_id, expires_utc) VALUES (?1, 'email_verify', ?2, ?3)",
                    params![format!("ch:{i3}:{code_hash}"), u3, exp],
                )?;
                tx.execute("UPDATE notification_channels SET last_error = NULL WHERE id = ?1", [&i3])?;
            } else {
                tx.execute("UPDATE notification_channels SET last_error = ?2 WHERE id = ?1", params![i3, DELIVERY_FAILED])?;
            }
            let _ = now;
            Ok(())
        })
        .await?;
    res.map_err(|_| ApiError::BadRequest(DELIVERY_FAILED))
}

async fn create_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let kind = b.get("kind").and_then(Value::as_str).unwrap_or("").to_string();
    let label = b.get("label").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if label.is_empty() || label.chars().count() > 100 || crate::util::has_controls(&label, false) {
        return Err(ApiError::Validation("label".into()));
    }
    let cfg = parse_config(&kind, b.get("config"))?;
    let events = parse_events(&s, b.get("events"))?;
    let id = crate::util::new_id();
    let blob = s.secrets.seal(&channel_ad(&id, &caller.user_id, &kind), cfg.to_string().as_bytes()).map_err(ApiError::internal)?;
    let now = s.now();
    let (i2, u2) = (id.clone(), caller.user_id.clone());
    s.db
        .write(move |tx| -> Result<(), DbError> {
            tx.execute(
                "INSERT INTO notification_channels (id, user_id, kind, label, config_encrypted, events_json, created_utc) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![i2, u2, kind, label, blob, json!(events).to_string(), now],
            )?;
            Ok(())
        })
        .await?;
    let test = send_test(&s, &id, &caller.user_id).await;
    let st = s.clone();
    let (i3, u3) = (id.clone(), caller.user_id.clone());
    let mut v = s
        .db
        .read(move |tx| -> Result<Value, DbError> {
            Ok(tx.query_row(&format!("SELECT {CH_COLS} FROM notification_channels WHERE id = ?1 AND user_id = ?2"), params![i3, u3], |r| channel_json(&st, r))?)
        })
        .await?;
    v["test_sent"] = json!(test.is_ok());
    Ok((StatusCode::CREATED, Json(v)).into_response())
}

async fn patch_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(id): Path<String>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let events = if b.contains_key("events") { Some(parse_events(&s, b.get("events"))?) } else { None };
    let enabled = match b.get("enabled") {
        None => None,
        Some(Value::Bool(e)) => Some(*e),
        _ => return Err(ApiError::Validation("enabled".into())),
    };
    let label = match b.get("label") {
        None => None,
        Some(Value::String(l)) if !l.trim().is_empty() && l.chars().count() <= 100 && !crate::util::has_controls(l, false) => Some(l.trim().to_string()),
        _ => return Err(ApiError::Validation("label".into())),
    };
    let st = s.clone();
    let v = s
        .db
        .write(move |tx| -> ApiResult<Value> {
            let n: Option<i64> = tx.query_row("SELECT 1 FROM notification_channels WHERE id = ?1 AND user_id = ?2", params![id, caller.user_id], |r| r.get(0)).optional()?;
            n.ok_or(ApiError::NotFound)?;
            if let Some(e) = events {
                tx.execute("UPDATE notification_channels SET events_json = ?2 WHERE id = ?1", params![id, json!(e).to_string()])?;
            }
            if let Some(e) = enabled {
                tx.execute("UPDATE notification_channels SET enabled = ?2 WHERE id = ?1", params![id, e as i64])?;
            }
            if let Some(l) = label {
                tx.execute("UPDATE notification_channels SET label = ?2 WHERE id = ?1", params![id, l])?;
            }
            Ok(tx.query_row(&format!("SELECT {CH_COLS} FROM notification_channels WHERE id = ?1"), [&id], |r| channel_json(&st, r))?)
        })
        .await?;
    Ok(Json(v).into_response())
}

async fn delete_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(id): Path<String>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let n = s
        .db
        .write(move |tx| -> Result<usize, DbError> { Ok(tx.execute("DELETE FROM notification_channels WHERE id = ?1 AND user_id = ?2", params![id, caller.user_id])?) })
        .await?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn test_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(id): Path<String>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    send_test(&s, &id, &caller.user_id).await?;
    Ok(Json(json!({"status": "sent"})).into_response())
}

async fn verify_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(id): Path<String>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let code = b.get("code").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let h = crate::util::sha256_hex(format!("{id}|{code}").as_bytes());
    let now = s.now();
    s.db
        .write(move |tx| -> ApiResult<()> {
            let n = tx.execute(
                "UPDATE auth_challenges SET used_utc = ?3 WHERE challenge = ?1 AND user_id = ?2 AND used_utc IS NULL AND expires_utc > ?3",
                params![format!("ch:{id}:{h}"), caller.user_id, now],
            )?;
            if n != 1 {
                return Err(ApiError::Validation("code".into()));
            }
            tx.execute("UPDATE notification_channels SET verified_utc = ?2 WHERE id = ?1 AND user_id = ?3", params![id, now, caller.user_id])?;
            Ok(())
        })
        .await?;
    Ok(Json(json!({"status": "ok"})).into_response())
}

async fn sender_route(AxState(s): AxState<State>) -> ApiResult<Response> {
    let k = server_nostr_keys(&s).ok_or(ApiError::NotFound)?;
    let npub = nostr::ToBech32::to_bech32(&k.public_key()).map_err(ApiError::internal)?;
    Ok(Json(json!({"npub": npub, "pubkey": k.public_key().to_hex(), "relay": s.cfg.nostr_relay, "relay_addresses": s.cfg.nostr_relay_addresses})).into_response())
}
