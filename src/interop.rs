//! Cards, links, backlinks and peer cards (B §6 interop; TS §12.4, §8 Interop).

use std::collections::HashSet;

use axum::body::Bytes;
use axum::extract::{Path, Query, State as AxState};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};

use crate::accounts::household_tx;
use crate::auth::Caller;
use crate::db::{next_change_seq, DbError};
use crate::error::{bad, ApiError, ApiResult};
use crate::records::{self, parse_ref, Record, RecordType};
use crate::routes::{json_object, Access, Ctx, RouteTable, Scope};
use crate::server::State;

pub fn register(t: &mut RouteTable) {
    t.add(Method::GET, "/cards/{ref}", Access::Token(Scope::Read), card_route);
    t.add(Method::POST, "/cards", Access::Token(Scope::Read), cards_route);
    t.add(Method::GET, "/links", Access::Token(Scope::Read), links_route);
    t.add(Method::POST, "/backlinks", Access::Token(Scope::Backlink), backlinks_route);
    t.add(Method::GET, "/peer-cards", Access::Token(Scope::Read), peer_cards_route);
    t.add(Method::GET, "/me/peer-tokens", Access::Session, list_peer_tokens);
    t.add(Method::POST, "/me/peer-tokens", Access::Session, add_peer_token);
    t.add(Method::DELETE, "/me/peer-tokens/{id}", Access::Session, remove_peer_token);
    let names: Vec<(&'static str, &'static str)> = t.state().app.records.iter().map(|r| (r.name, r.plural)).collect();
    for (name, plural) in names {
        let p = format!("/households/{{slug}}/{plural}/{{id}}/links");
        t.add(Method::POST, &p, Access::Token(Scope::Write), move |s, e, pa, b| add_link_route(s, e, pa, b, name));
        t.add(Method::DELETE, &p, Access::Token(Scope::Write), move |s, e, pa, q| remove_link_route(s, e, pa, q, name));
    }
}

/// A link relation: trimmed, `related` when absent, at most 64 characters, no control characters.
pub fn relation(v: Option<&Value>) -> ApiResult<String> {
    match v {
        None | Some(Value::Null) => Ok("related".into()),
        Some(Value::String(r)) => {
            let r = r.trim();
            if r.is_empty() {
                return Ok("related".into());
            }
            if r.chars().count() > 64 || crate::util::has_controls(r, false) {
                return Err(ApiError::Validation("relation".into()));
            }
            Ok(r.to_string())
        }
        _ => Err(ApiError::Validation("relation".into())),
    }
}

fn unknown_ref() -> ApiError {
    ApiError::Validation("unknown record reference".into())
}

/// The audience rule for a link from `rec` to `to_ref` (TS §12.4). Other apps' refs pass.
fn check_link_target(tx: &Transaction<'_>, s: &State, caller: &Caller, rec: &Record, to_ref: &str) -> ApiResult<()> {
    let (app, t, id) = parse_ref(to_ref).ok_or(ApiError::BadRequest(bad::REF))?;
    if app != s.app.name {
        return Ok(());
    }
    let trt = s.app.record(t).ok_or_else(unknown_ref)?;
    let target = records::load(tx, trt, id)?.ok_or_else(unknown_ref)?;
    if target.id == rec.id || !records::can_see(tx, caller, &target)? || target.household_id != rec.household_id {
        return Err(unknown_ref());
    }
    let ok = match rec.visibility.as_str() {
        "household" => target.visibility == "household",
        _ => target.visibility == "household" || target.owner_user_id == rec.owner_user_id,
    };
    if !ok {
        return Err(unknown_ref());
    }
    Ok(())
}

/// Add one link (idempotent). Returns whether it was new.
pub fn add_link_tx(tx: &Transaction<'_>, s: &State, caller: &Caller, rt: &RecordType, rec: &Record, to_ref: &str, rel: &str) -> ApiResult<bool> {
    check_link_target(tx, s, caller, rec, to_ref)?;
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM record_links WHERE from_type = ?1 AND from_id = ?2 AND to_ref = ?3 AND relation = ?4",
            params![rt.name, rec.id, to_ref, rel],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_some() {
        return Ok(false);
    }
    let seq = next_change_seq(tx)?;
    tx.execute(
        "INSERT INTO record_links (id, household_id, from_type, from_id, to_ref, relation, created_by_user_id, created_utc, change_seq)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![crate::util::new_id(), rec.household_id, rt.name, rec.id, to_ref, rel, caller.user_id, s.now(), seq],
    )?;
    records::touch(tx, rt, &rec.id)?;
    Ok(true)
}

pub fn remove_link_tx(tx: &Transaction<'_>, rt: &RecordType, rec: &Record, to_ref: &str, rel: &str) -> ApiResult<bool> {
    let n = tx.execute(
        "DELETE FROM record_links WHERE from_type = ?1 AND from_id = ?2 AND to_ref = ?3 AND relation = ?4",
        params![rt.name, rec.id, to_ref, rel],
    )?;
    if n > 0 {
        records::touch(tx, rt, &rec.id)?;
    }
    Ok(n > 0)
}

/// Replace a record's links with `links` (an edit's `links` list). Links the caller can't see are
/// kept: an edit never removes what the editor couldn't see.
pub fn replace_links_tx(tx: &Transaction<'_>, s: &State, caller: &Caller, rt: &RecordType, rec: &Record, links: &[(String, String)]) -> ApiResult<()> {
    let want: HashSet<(String, String)> = links.iter().cloned().collect();
    let mut st = tx.prepare("SELECT to_ref, relation FROM record_links WHERE from_type = ?1 AND from_id = ?2")?;
    let have: Vec<(String, String)> = st.query_map(params![rt.name, rec.id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    for (r, rel) in &have {
        if !want.contains(&(r.clone(), rel.clone())) && target_visible(tx, s, caller, r)? {
            remove_link_tx(tx, rt, rec, r, rel)?;
        }
    }
    for (r, rel) in links {
        add_link_tx(tx, s, caller, rt, rec, r, rel)?;
    }
    Ok(())
}

pub fn link_targets(tx: &Transaction<'_>, rtype: &str, id: &str) -> rusqlite::Result<Vec<(String,)>> {
    let mut st = tx.prepare("SELECT to_ref FROM record_links WHERE from_type = ?1 AND from_id = ?2")?;
    let v = st.query_map(params![rtype, id], |r| Ok((r.get(0)?,)))?.collect::<Result<_, _>>()?;
    Ok(v)
}

/// Whether the caller sees a link target now: this app's records by the list rule; others' always
/// (their own app decides what the viewer sees).
fn target_visible(tx: &Transaction<'_>, s: &State, caller: &Caller, to_ref: &str) -> rusqlite::Result<bool> {
    let Some((app, t, id)) = parse_ref(to_ref) else { return Ok(false) };
    if app != s.app.name {
        return Ok(true);
    }
    let Some(rt) = s.app.record(t) else { return Ok(false) };
    match records::load(tx, rt, id)? {
        Some(r) => records::can_see(tx, caller, &r),
        None => Ok(false),
    }
}

/// A record's outgoing links the caller can see, ordered by ref then relation.
pub fn visible_links(tx: &Transaction<'_>, s: &State, caller: &Caller, rtype: &str, id: &str) -> rusqlite::Result<Vec<Value>> {
    let mut st = tx.prepare("SELECT to_ref, relation FROM record_links WHERE from_type = ?1 AND from_id = ?2 ORDER BY to_ref, relation")?;
    let rows: Vec<(String, String)> = st.query_map(params![rtype, id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    let mut out = vec![];
    for (r, rel) in rows {
        if target_visible(tx, s, caller, &r)? {
            out.push(json!({"ref": r, "relation": rel}));
        }
    }
    Ok(out)
}

/// A card (TS §12.4): `{ref, household, type, title, summary, icon, date, figures, url, updated_utc}`.
pub fn card_json(tx: &Transaction<'_>, s: &State, caller: &Caller, rt: &RecordType, rec: &Record, slug: &str) -> rusqlite::Result<Value> {
    let rec = &*records::as_seen_by(tx, s, caller, rt, rec)?;
    let parts = rt.hooks.card(tx, s, caller, rt, rec);
    let path = match &s.app.card_url {
        Some(f) => f(slug, rt, rec),
        None => format!("/{slug}/{}/{}", rt.plural, rec.id),
    };
    Ok(json!({
        "ref": s.ref_of(rt.name, &rec.id),
        "household": slug,
        "type": rt.name,
        "title": parts.title,
        "summary": parts.summary,
        "icon": parts.icon,
        "date": parts.date,
        "figures": parts.figures.iter().map(|(l, v)| json!({"label": l, "value": v})).collect::<Vec<_>>(),
        "url": format!("{}{}", s.cfg.public_url, path),
        "updated_utc": rec.updated_utc,
    }))
}

pub fn card_for_ref(tx: &Transaction<'_>, s: &State, caller: &Caller, r: &str) -> ApiResult<Option<Value>> {
    match records::resolve_ref(tx, s, caller, r)? {
        Some((rt, rec)) => {
            let slug = crate::accounts::slug_of(tx, &rec.household_id)?;
            Ok(Some(card_json(tx, s, caller, rt, &rec, &slug)?))
        }
        None => Ok(None),
    }
}

async fn card_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(r): Path<String>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let st = s.clone();
    let v = s.db.read(move |tx| card_for_ref(tx, &st, &caller, &r)?.ok_or(ApiError::NotFound)).await?;
    Ok(Json(v).into_response())
}

/// Cards for a list of refs; malformed, missing and hidden refs are all left out alike.
pub fn cards_tx(tx: &Transaction<'_>, s: &State, caller: &Caller, refs: &[String]) -> ApiResult<Value> {
    let mut seen = HashSet::new();
    let mut out = vec![];
    for r in refs {
        if !seen.insert(r.clone()) {
            continue;
        }
        if parse_ref(r).is_none() {
            continue;
        }
        if let Some(c) = card_for_ref(tx, s, caller, r)? {
            out.push(c);
        }
    }
    Ok(json!({"cards": out}))
}

pub fn parse_refs(v: Option<&Value>) -> ApiResult<Vec<String>> {
    let arr = v.and_then(Value::as_array).ok_or(ApiError::BadRequest(bad::REFS))?;
    if arr.is_empty() || arr.len() > 100 {
        return Err(ApiError::BadRequest(bad::REFS));
    }
    arr.iter().map(|x| x.as_str().map(str::to_string).ok_or(ApiError::BadRequest(bad::REFS))).collect()
}

async fn cards_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let refs = parse_refs(b.get("refs"))?;
    let st = s.clone();
    let v = s.db.read(move |tx| cards_tx(tx, &st, &caller, &refs)).await?;
    Ok(Json(v).into_response())
}

type Q = Query<std::collections::HashMap<String, String>>;

/// `{ref, links, linked_from}` for a visible ref.
pub fn links_tx(tx: &Transaction<'_>, s: &State, caller: &Caller, r: &str) -> ApiResult<Value> {
    let (rt, rec) = records::resolve_ref(tx, s, caller, r)?.ok_or(ApiError::NotFound)?;
    let links = visible_links(tx, s, caller, rt.name, &rec.id)?;
    let mut st = tx.prepare("SELECT from_type, from_id, relation FROM record_links WHERE to_ref = ?1 AND household_id = ?2")?;
    let rows: Vec<(String, String, String)> =
        st.query_map(params![r, rec.household_id], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)))?.collect::<Result<_, _>>()?;
    let mut from = vec![];
    for (ft, fid, rel) in rows {
        if let Some(frt) = s.app.record(&ft) {
            if let Some(fr) = records::load(tx, frt, &fid)? {
                if records::can_see(tx, caller, &fr)? {
                    from.push((s.ref_of(&ft, &fid), rel));
                }
            }
        }
    }
    from.sort();
    let backlinks: Vec<(String, String)> = {
        let mut st = tx.prepare("SELECT from_ref, relation FROM record_backlinks WHERE to_ref = ?1 ORDER BY from_ref, relation")?;
        let v = st.query_map([r], |x| Ok((x.get(0)?, x.get(1)?)))?.collect::<Result<_, _>>()?;
        v
    };
    Ok(json!({
        "ref": r,
        "links": links,
        "linked_from": from.into_iter().map(|(r, rel)| json!({"ref": r, "relation": rel})).collect::<Vec<_>>(),
        // Notices from other apps; shown as "linked from" only once the viewer's own peer token
        // confirms the other record (`GET /peer-cards`).
        "backlink_notices": backlinks.into_iter().map(|(r, rel)| json!({"ref": r, "relation": rel})).collect::<Vec<_>>(),
    }))
}

async fn links_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Query(q): Q) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let r = q.get("ref").cloned().ok_or(ApiError::BadRequest(bad::REF))?;
    if parse_ref(&r).is_none() {
        return Err(ApiError::BadRequest(bad::REF));
    }
    let st = s.clone();
    let mut v = s.db.read(move |tx| links_tx(tx, &st, &caller, &r)).await?;
    // Agents and other keys never see unconfirmed notices.
    if ctx.caller()?.is_agent() {
        v["backlink_notices"] = json!([]);
    }
    Ok(Json(v).into_response())
}

async fn add_link_route(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path((slug, id)): Path<(String, String)>,
    body: Bytes,
    name: &'static str,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let to = b.get("ref").and_then(Value::as_str).ok_or(ApiError::BadRequest(bad::REF))?.to_string();
    if parse_ref(&to).is_none() {
        return Err(ApiError::BadRequest(bad::REF));
    }
    let rel = relation(b.get("relation"))?;
    let st = s.clone();
    let (new, r2) = (to.clone(), rel.clone());
    let added = s
        .db
        .write(move |tx| -> ApiResult<bool> {
            let rt = st.app.record(name).expect("registered");
            let h = household_tx(tx, &caller, &slug)?;
            let rec = records::load(tx, rt, &id.to_ascii_lowercase())?.ok_or(ApiError::NotFound)?;
            if rec.household_id != h.id || !records::can_see(tx, &caller, &rec)? {
                return Err(ApiError::NotFound);
            }
            if !h.role.writes() || !(rec.owner_user_id == caller.user_id
                || (st.app.edit_policy == records::EditPolicy::HouseholdContributors && rec.visibility == "household"))
            {
                return Err(ApiError::Forbidden);
            }
            add_link_tx(tx, &st, &caller, rt, &rec, &new, &r2)
        })
        .await?;
    let code = if added { StatusCode::CREATED } else { StatusCode::OK };
    Ok((code, Json(json!({"ref": to, "relation": rel}))).into_response())
}

async fn remove_link_route(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path((slug, id)): Path<(String, String)>,
    Query(q): Q,
    name: &'static str,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let to = q.get("ref").cloned().ok_or(ApiError::BadRequest(bad::REF))?;
    let rel = relation(q.get("relation").map(|r| Value::String(r.clone())).as_ref())?;
    let st = s.clone();
    let removed = s
        .db
        .write(move |tx| -> ApiResult<bool> {
            let rt = st.app.record(name).expect("registered");
            let h = household_tx(tx, &caller, &slug)?;
            let rec = records::load(tx, rt, &id.to_ascii_lowercase())?.ok_or(ApiError::NotFound)?;
            if rec.household_id != h.id || !records::can_see(tx, &caller, &rec)? {
                return Err(ApiError::NotFound);
            }
            if !h.role.writes() || !(rec.owner_user_id == caller.user_id
                || (st.app.edit_policy == records::EditPolicy::HouseholdContributors && rec.visibility == "household"))
            {
                return Err(ApiError::Forbidden);
            }
            remove_link_tx(tx, rt, &rec, &to, &rel)
        })
        .await?;
    if !removed {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Always `202`, whether or not `to_ref` exists or is visible (TS §8 Interop).
async fn backlinks_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let accepted = (StatusCode::ACCEPTED, Json(json!({"status": "accepted"}))).into_response();
    let key = format!("backlink:{}", caller.token_id.clone().unwrap_or_else(|| caller.user_id.clone()));
    if !s.backlink_rate.allow(&key, s.clock.unix()) {
        return Err(ApiError::RateLimited);
    }
    let Ok(b) = json_object(&body) else { return Ok(accepted) };
    let from = b.get("from_ref").and_then(Value::as_str).unwrap_or("").to_string();
    let to = b.get("to_ref").and_then(Value::as_str).unwrap_or("").to_string();
    let Ok(rel) = relation(b.get("relation")) else { return Ok(accepted) };
    let (Some(_), Some((app, _, _))) = (parse_ref(&from), parse_ref(&to)) else { return Ok(accepted) };
    if app != s.app.name {
        return Ok(accepted);
    }
    let now = s.now();
    let tid = caller.token_id.clone();
    let _ = s
        .db
        .write(move |tx| -> Result<(), DbError> {
            tx.execute(
                "INSERT INTO record_backlinks (to_ref, from_ref, relation, received_from_token_id, received_utc) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(to_ref, from_ref, relation) DO UPDATE SET received_utc = excluded.received_utc",
                params![to, from, rel, tid, now],
            )?;
            Ok(())
        })
        .await;
    Ok(accepted)
}

/// `GET /peer-cards?refs=a,b`: cards from other apps, fetched with the caller's own `peer_app`
/// token for that app. An app that is down or refuses gives a plain reference.
async fn peer_cards_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Query(q): Q) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let refs: Vec<String> = q.get("refs").map(|r| r.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
    if refs.is_empty() || refs.len() > 100 {
        return Err(ApiError::BadRequest(bad::REFS));
    }
    let mut by_app: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for r in &refs {
        if let Some((app, _, _)) = parse_ref(r) {
            by_app.entry(app.to_string()).or_default().push(r.clone());
        }
    }
    let mut cards: std::collections::HashMap<String, Value> = Default::default();
    for (app, list) in by_app {
        if app == s.app.name {
            let st = s.clone();
            let c = caller.clone();
            let v = s.db.read(move |tx| cards_tx(tx, &st, &c, &list)).await?;
            for card in v["cards"].as_array().cloned().unwrap_or_default() {
                if let Some(r) = card["ref"].as_str() {
                    cards.insert(r.to_string(), card.clone());
                }
            }
            continue;
        }
        let Some(base) = s.cfg.peers.get(&app).cloned() else { continue };
        let uid = caller.user_id.clone();
        let app2 = app.clone();
        let cred = s
            .db
            .read(move |tx| -> Result<Option<(String, Vec<u8>, Option<String>)>, DbError> {
                Ok(tx
                    .query_row(
                        "SELECT id, secret_encrypted, household_id FROM credentials WHERE owner_user_id = ?1 AND kind = 'peer_app' AND label = ?2",
                        params![uid, app2],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?)
            })
            .await?;
        let Some((cid, blob, hh)) = cred else { continue };
        let Some(token) = s.secrets.open_credential(&cid, Some(&caller.user_id), hh.as_deref(), "peer_app", &blob) else { continue };
        let url = format!("{}/api/v1/cards", base.trim_end_matches('/'));
        if let Ok(v) = s.outbound.post_json_admin(&url, &json!({"refs": list}), Some(&token)).await {
            for card in v["cards"].as_array().cloned().unwrap_or_default() {
                if let Some(r) = card["ref"].as_str() {
                    if list.iter().any(|x| x == r) {
                        cards.insert(r.to_string(), card.clone());
                    }
                }
            }
        }
    }
    let out: Vec<Value> = refs.iter().map(|r| cards.get(r).cloned().unwrap_or_else(|| json!({"ref": r, "unavailable": true}))).collect();
    Ok(Json(json!({"cards": out})).into_response())
}

/// Why another app gave no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerError {
    /// This server doesn't know where the app is, or the person hasn't given it a key.
    NotConnected,
    /// The app turned the person's key down: it was removed there, or doesn't allow this.
    Refused,
    /// The app is down, or its answer couldn't be read.
    Unavailable,
}

impl PeerError {
    pub fn as_str(self) -> &'static str {
        match self {
            PeerError::NotConnected => "not_connected",
            PeerError::Refused => "refused",
            PeerError::Unavailable => "unavailable",
        }
    }
}

/// How long another app may take: a page waits on this, and an app that is stopped may never answer.
const PEER_WAIT: std::time::Duration = std::time::Duration::from_secs(4);

/// `GET <path>` on another app with the key this person gave for it, never anyone else's. `path`
/// starts at `/api/v1/` and is the app's own to build: nothing from a request goes in unencoded.
pub async fn ask_peer(s: &State, user_id: &str, app: &str, path: &str) -> Result<Value, PeerError> {
    let base = s.cfg.peers.get(app).ok_or(PeerError::NotConnected)?;
    let (uid, name) = (user_id.to_string(), app.to_string());
    let (id, household, blob) = s
        .db
        .read(move |tx| -> Result<Option<(String, Option<String>, Vec<u8>)>, DbError> {
            Ok(tx
                .query_row(
                    "SELECT id, household_id, secret_encrypted FROM credentials WHERE owner_user_id = ?1 AND kind = 'peer_app' AND label = ?2",
                    params![uid, name],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?)
        })
        .await
        .map_err(|_| PeerError::Unavailable)?
        .ok_or(PeerError::NotConnected)?;
    let token = s.secrets.open_credential(&id, Some(user_id), household.as_deref(), "peer_app", &blob).ok_or(PeerError::Refused)?;
    let url = format!("{}{path}", base.trim_end_matches('/'));
    match tokio::time::timeout(PEER_WAIT, s.outbound.get_json_admin(&url, &token)).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(Some(401 | 403))) => Err(PeerError::Refused),
        _ => Err(PeerError::Unavailable),
    }
}

async fn list_peer_tokens(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let rows = s
        .db
        .read(move |tx| -> Result<Vec<Value>, DbError> {
            let mut st = tx.prepare(
                "SELECT id, label, needs_reentry, created_utc, last_used_utc FROM credentials WHERE owner_user_id = ?1 AND kind = 'peer_app' ORDER BY label",
            )?;
            let v = st
                .query_map([&caller.user_id], |r| {
                    Ok(json!({"id": r.get::<_, String>(0)?, "app": r.get::<_, String>(1)?, "needs_reentry": r.get::<_, i64>(2)? == 1,
                        "created_utc": r.get::<_, String>(3)?, "last_used_utc": r.get::<_, Option<String>>(4)?}))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(v)
        })
        .await?;
    // `peers`: the apps this server knows how to reach, connected or not.
    let peers: Vec<&String> = s.cfg.peers.keys().collect();
    Ok(Json(json!({"peer_tokens": rows, "peers": peers})).into_response())
}

/// `{app, token}`: a `peer_app` token the person minted in another app, stored encrypted.
async fn add_peer_token(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let app = b.get("app").and_then(Value::as_str).unwrap_or("").to_string();
    let token = b.get("token").and_then(Value::as_str).unwrap_or("").to_string();
    if app.is_empty() || app.len() > 40 || !app.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') || app == s.app.name {
        return Err(ApiError::Validation("app".into()));
    }
    if token.is_empty() || token.len() > 500 {
        return Err(ApiError::Validation("token".into()));
    }
    let id = crate::util::new_id();
    let blob = s.secrets.seal_credential(&id, Some(&caller.user_id), None, "peer_app", &token).map_err(ApiError::internal)?;
    let now = s.now();
    let i2 = id.clone();
    s.db
        .write(move |tx| -> Result<(), DbError> {
            tx.execute("DELETE FROM credentials WHERE owner_user_id = ?1 AND kind = 'peer_app' AND label = ?2", params![caller.user_id, app])?;
            tx.execute(
                "INSERT INTO credentials (id, owner_user_id, kind, label, secret_encrypted, created_utc) VALUES (?1, ?2, 'peer_app', ?3, ?4, ?5)",
                params![i2, caller.user_id, app, blob, now],
            )?;
            Ok(())
        })
        .await?;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))).into_response())
}

async fn remove_peer_token(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(id): Path<String>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let n = s
        .db
        .write(move |tx| -> Result<usize, DbError> {
            Ok(tx.execute("DELETE FROM credentials WHERE id = ?1 AND owner_user_id = ?2 AND kind = 'peer_app'", params![id, caller.user_id])?)
        })
        .await?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}
