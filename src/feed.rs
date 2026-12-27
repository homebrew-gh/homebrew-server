//! The change feed (B §7; TS §12.2), merging every registered record type with removals.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use axum::extract::{Path, Query, State as AxState};
use axum::http::Method;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rusqlite::types::Value as SqlValue;
use rusqlite::{params_from_iter, Transaction};
use serde_json::{json, Value};

use crate::accounts::household_tx;
use crate::auth::Caller;
use crate::db::{current_change_seq, meta_get};
use crate::error::{bad, ApiError, ApiResult};
use crate::records::{self, visible_clause, RecordType};
use crate::routes::{Access, Ctx, RouteTable, Scope};
use crate::server::State;

pub fn register(t: &mut RouteTable) {
    t.add(Method::GET, "/households/{slug}/changes", Access::Token(Scope::Read), changes_route);
}

const CURSOR_PLAIN: usize = 1 + 8 + 8 + 16;
const CURSOR_WIRE: usize = 12 + CURSOR_PLAIN + 16;

fn cursor_key(app: &str, epoch: &str) -> [u8; 32] {
    crate::util::sha256(format!("{app} sync cursor v1|{epoch}").as_bytes())
}

fn binding(household_id: &str, caller: &Caller) -> [u8; 16] {
    let who = if caller.is_agent() { "agent" } else { "person" };
    let h = crate::util::sha256(format!("{household_id}|{}|{}|{who}", caller.user_id, caller.vis_key()).as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b
}

pub fn seal_cursor(app: &str, epoch: &str, household_id: &str, caller: &Caller, pos: i64, floor: i64) -> String {
    let mut plain = Vec::with_capacity(CURSOR_PLAIN);
    plain.push(1u8);
    plain.extend_from_slice(&pos.to_be_bytes());
    plain.extend_from_slice(&floor.to_be_bytes());
    plain.extend_from_slice(&binding(household_id, caller));
    let cipher = Aes256Gcm::new_from_slice(&cursor_key(app, epoch)).expect("32-byte key");
    let nonce: [u8; 12] = rand::random();
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), plain.as_ref()).expect("seal");
    let mut wire = nonce.to_vec();
    wire.extend_from_slice(&ct);
    crate::util::b64url(&wire)
}

pub enum CursorError {
    Malformed,
    Resync,
}

pub fn open_cursor(app: &str, epoch: &str, household_id: &str, caller: &Caller, c: &str) -> Result<(i64, i64), CursorError> {
    let wire = crate::util::b64url_decode(c).ok_or(CursorError::Malformed)?;
    if wire.len() != CURSOR_WIRE {
        return Err(CursorError::Malformed);
    }
    let cipher = Aes256Gcm::new_from_slice(&cursor_key(app, epoch)).expect("32-byte key");
    let plain = cipher.decrypt(Nonce::from_slice(&wire[..12]), &wire[12..]).map_err(|_| CursorError::Resync)?;
    if plain.len() != CURSOR_PLAIN || plain[0] != 1 {
        return Err(CursorError::Resync);
    }
    let pos = i64::from_be_bytes(plain[1..9].try_into().expect("8"));
    let floor = i64::from_be_bytes(plain[9..17].try_into().expect("8"));
    if !crate::util::ct_eq(&plain[17..33], &binding(household_id, caller)) {
        return Err(CursorError::Resync);
    }
    Ok((pos, floor))
}

/// What a change number belongs to.
enum Found<'a> {
    Record(&'a RecordType, String),
    Removed(Value),
}

/// A page of the feed (also used by MCP `recent_changes`).
pub fn page(
    tx: &Transaction<'_>,
    s: &State,
    caller: &Caller,
    slug: &str,
    cursor: Option<&str>,
    limit: i64,
    start_now: bool,
) -> ApiResult<Value> {
    let h = household_tx(tx, caller, slug)?;
    let epoch = meta_get(tx, "sync_epoch")?.unwrap_or_default();
    let pruned: i64 = meta_get(tx, "removals_pruned_seq")?.and_then(|v| v.parse().ok()).unwrap_or(0);
    let top = current_change_seq(tx)?;
    if start_now {
        return Ok(json!({"changed": [], "removed": [], "next_cursor": seal_cursor(s.app.name, &epoch, &h.id, caller, top, top), "more": false}));
    }
    let (pos, floor) = match cursor {
        None => (0, top),
        Some(c) => match open_cursor(s.app.name, &epoch, &h.id, caller, c) {
            Ok(v) => v,
            Err(CursorError::Malformed) => return Err(ApiError::BadRequest(bad::CURSOR)),
            Err(CursorError::Resync) => return Err(ApiError::Resync),
        },
    };
    if pos > top || pos < 0 {
        return Err(ApiError::Resync);
    }
    if pos > 0 && pos < pruned {
        return Err(ApiError::Resync);
    }
    // The change numbers first, and then only the records this page sends.
    let mut found: Vec<(i64, Found)> = vec![];
    for rt in &s.app.records {
        // Live records the caller sees, and deleted markers the caller is owed.
        let (vis, vp) = visible_clause(caller);
        let sql = format!(
            "SELECT r.change_seq, r.id FROM {} r WHERE r.household_id = ? AND r.change_seq > ? AND r.change_seq <= ? AND {vis}
             AND (r.deleted_utc IS NULL OR r.change_seq > ?) ORDER BY r.change_seq LIMIT ?",
            rt.table
        );
        let mut p = vec![SqlValue::Text(h.id.clone()), SqlValue::Integer(pos), SqlValue::Integer(top)];
        p.extend(vp);
        p.push(SqlValue::Integer(floor));
        p.push(SqlValue::Integer(limit + 1));
        let mut st = tx.prepare(&sql)?;
        let rows = st.query_map(params_from_iter(p), |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (seq, id) = row?;
            found.push((seq, Found::Record(rt, id)));
        }
    }
    // Removals owed: the token allows the old visibility, the caller could see it, and either it
    // is gone or the caller can't see it now.
    {
        let mut st = tx.prepare(
            "SELECT change_seq, record_type, record_id, owner_user_id, was_visibility, reason FROM record_removals
             WHERE household_id = ?1 AND change_seq > ?2 AND change_seq <= ?3 AND change_seq > ?4 ORDER BY change_seq",
        )?;
        let rows = st
            .query_map(
                rusqlite::params![h.id, pos, top, floor],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?)),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let mut owed = 0i64;
        for (seq, rtype, rid, owner, was, reason) in rows {
            if !caller.allows_visibility(&was) {
                continue;
            }
            let owns = owner.as_deref() == Some(caller.user_id.as_str());
            if !(owns || was == "household") {
                continue;
            }
            if reason == "narrowed" {
                let still = match s.app.record(&rtype) {
                    Some(rt) => match records::load(tx, rt, &rid)? {
                        Some(rec) => records::can_see(tx, caller, &rec)?,
                        None => false,
                    },
                    None => false,
                };
                if still {
                    continue;
                }
            }
            found.push((seq, Found::Removed(json!({"ref": s.ref_of(&rtype, &rid), "id": rid}))));
            owed += 1;
            if owed > limit {
                break;
            }
        }
    }
    found.sort_by_key(|(seq, _)| *seq);
    let more = found.len() as i64 > limit;
    found.truncate(limit as usize);
    let last = found.last().map(|(seq, _)| *seq);
    let mut changed = vec![];
    let mut removed = vec![];
    for (i, (_, it)) in found.into_iter().enumerate() {
        match it {
            Found::Record(rt, id) => {
                let rec = records::load(tx, rt, &id)?.ok_or_else(|| ApiError::internal("a record left during a read"))?;
                let mut v = if rec.deleted_utc.is_some() {
                    json!({"ref": s.ref_of(rt.name, &rec.id), "id": rec.id, "deleted": true})
                } else {
                    let mut v = records::to_json(tx, s, caller, rt, &rec, &h.slug)?;
                    v["deleted"] = json!(false);
                    v
                };
                v["pos"] = json!(i + 1);
                changed.push(v);
            }
            Found::Removed(mut v) => {
                v["pos"] = json!(i + 1);
                removed.push(v);
            }
        }
    }
    let next_pos = if more { last.unwrap_or(top) } else { top };
    Ok(json!({
        "changed": changed,
        "removed": removed,
        "next_cursor": seal_cursor(s.app.name, &epoch, &h.id, caller, next_pos, floor),
        "more": more,
    }))
}

type Q = Query<std::collections::HashMap<String, String>>;

async fn changes_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(slug): Path<String>, Query(q): Q) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let limit = crate::util::parse_limit(q.get("limit").map(String::as_str), 1, 1000, 500).ok_or(ApiError::BadRequest(bad::LIMIT))?;
    let start_now = match q.get("start").map(String::as_str) {
        None => false,
        Some("now") if !q.contains_key("cursor") => true,
        _ => return Err(ApiError::BadRequest(bad::START)),
    };
    let cursor = q.get("cursor").cloned();
    let st = s.clone();
    let v = s.db.read(move |tx| page(tx, &st, &caller, &slug, cursor.as_deref(), limit, start_now)).await?;
    Ok(Json(v).into_response())
}
