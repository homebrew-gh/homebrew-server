//! Drafts and approval (B §8; TS §12.1, §12.4 proposals). Agents only draft; a person approves.

use axum::body::Bytes;
use axum::extract::{Path, Query, State as AxState};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Map, Value};

use crate::accounts::{household_tx, Household};
use crate::auth::Caller;
use crate::error::{bad, ApiError, ApiResult};
use crate::records::{self, parse_ref, Created};
use crate::routes::{json_object, Access, Ctx, RouteTable, Scope};
use crate::server::State;

pub fn register(t: &mut RouteTable) {
    t.add(Method::GET, "/households/{slug}/drafts", Access::Token(Scope::Read), list_route);
    t.add(Method::POST, "/households/{slug}/drafts", Access::Token(Scope::Draft), create_route);
    t.add(Method::PUT, "/households/{slug}/drafts/{id}", Access::Token(Scope::Draft), put_route);
    t.add(Method::DELETE, "/households/{slug}/drafts/{id}", Access::Token(Scope::Draft), delete_route);
    t.add(Method::POST, "/households/{slug}/drafts/{id}/done", Access::Token(Scope::Write), done_route);
}

fn draft_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, String>(0)?,
        "record_type": r.get::<_, String>(1)?,
        "target_id": r.get::<_, Option<String>>(2)?,
        "base_version": r.get::<_, Option<i64>>(3)?,
        "content": serde_json::from_str::<Value>(&r.get::<_, String>(4)?).unwrap_or(Value::Null),
        "drafted_by": r.get::<_, Option<String>>(5)?,
        "note": r.get::<_, Option<String>>(6)?,
        "created_utc": r.get::<_, String>(7)?,
        "updated_utc": r.get::<_, String>(8)?,
    }))
}

const COLS: &str = "id, record_type, target_id, base_version, content_json, drafted_by, note, created_utc, updated_utc";

/// The draft `id` as this caller may handle it: a token sees only drafts it made.
fn own_draft(tx: &Transaction<'_>, caller: &Caller, h: &Household, id: &str) -> ApiResult<(String, Option<String>, Option<i64>, String, Option<String>, Option<String>)> {
    let row: Option<(String, Option<String>, Option<i64>, String, Option<String>, Option<String>, Option<String>)> = tx
        .query_row(
            "SELECT record_type, target_id, base_version, content_json, drafted_by, note, drafted_by_token_id FROM drafts
             WHERE id = ?1 AND user_id = ?2 AND household_id = ?3",
            params![id, caller.user_id, h.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .optional()?;
    let (rt, target, base, content, by, note, by_token) = row.ok_or(ApiError::NotFound)?;
    if !caller.is_person() && by_token.as_deref() != caller.token_id.as_deref() {
        return Err(ApiError::NotFound);
    }
    Ok((rt, target, base, content, by, note))
}

type Q = Query<std::collections::HashMap<String, String>>;

async fn list_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(slug): Path<String>, Query(q): Q) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let filter = q.get("drafted_by").cloned();
    let rows = s
        .db
        .read(move |tx| -> ApiResult<Vec<Value>> {
            let h = household_tx(tx, &caller, &slug)?;
            let mut wh = vec!["user_id = ?1".to_string(), "household_id = ?2".to_string()];
            match filter.as_deref() {
                None => {}
                Some("agent") => wh.push("drafted_by GLOB 'agent:*'".into()),
                Some("importer") => wh.push("drafted_by GLOB 'importer:*'".into()),
                Some("any") => wh.push("drafted_by IS NOT NULL".into()),
                Some("self") => wh.push("drafted_by IS NULL".into()),
                Some(_) => return Err(ApiError::Validation("drafted_by".into())),
            }
            if !caller.is_person() {
                wh.push("drafted_by_token_id IS ?3".into());
            } else {
                wh.push("?3 IS NULL".into());
            }
            let tok = if caller.is_person() { None } else { caller.token_id.clone() };
            let mut st = tx.prepare(&format!("SELECT {COLS} FROM drafts WHERE {} ORDER BY updated_utc DESC, id DESC", wh.join(" AND ")))?;
            let v = st.query_map(params![caller.user_id, h.id, tok], draft_json)?.collect::<Result<Vec<_>, _>>()?;
            Ok(v)
        })
        .await?;
    Ok(Json(json!({"drafts": rows})).into_response())
}

fn note_of(b: &Map<String, Value>) -> ApiResult<Option<String>> {
    match b.get("note") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(n)) if n.chars().count() <= 500 && !crate::util::has_controls(n, false) => Ok(Some(n.trim().to_string())),
        _ => Err(ApiError::Validation("note".into())),
    }
}

/// The most bytes a draft's content may hold. A link has no type of its own.
fn max_draft(s: &State, record_type: &str) -> usize {
    s.app.record(record_type).map(|rt| rt.max_draft()).unwrap_or(256 * 1024)
}

/// The type a draft writes: refused when unknown, or when the app leaves that write to its operations.
fn draftable<'a>(s: &'a State, record_type: &str, edits: bool) -> ApiResult<&'a records::RecordType> {
    let write = if edits { records::Write::Edit } else { records::Write::Create };
    s.app.record(record_type).filter(|rt| rt.offers(write)).ok_or(ApiError::Validation("record_type".into()))
}

/// Check a draft at creation: an unknown type is `400`; an edit's target must be visible; a link's
/// records follow the link rule (TS §12.4).
fn check_new_draft(
    tx: &Transaction<'_>,
    s: &State,
    caller: &Caller,
    h: &Household,
    record_type: &str,
    target: Option<&str>,
    content: &Map<String, Value>,
) -> ApiResult<Option<i64>> {
    if record_type == "link" {
        if target.is_some() {
            return Err(ApiError::Validation("target_id".into()));
        }
        let unknown = || ApiError::Validation("unknown record reference".into());
        let from = content.get("from_ref").and_then(Value::as_str).ok_or_else(unknown)?;
        let to = content.get("to_ref").and_then(Value::as_str).ok_or_else(unknown)?;
        if parse_ref(from).is_none() || parse_ref(to).is_none() {
            return Err(unknown());
        }
        crate::interop::relation(content.get("relation"))?;
        let (_, rec) = records::resolve_ref(tx, s, caller, from)?.ok_or_else(unknown)?;
        if rec.household_id != h.id {
            return Err(unknown());
        }
        if let Some((app, t, id)) = parse_ref(to) {
            if app == s.app.name {
                let trt = s.app.record(t).ok_or_else(unknown)?;
                let target = records::load(tx, trt, id)?.ok_or_else(unknown)?;
                let ok = records::can_see(tx, caller, &target)?
                    && target.household_id == rec.household_id
                    && match rec.visibility.as_str() {
                        "household" => target.visibility == "household",
                        _ => target.visibility == "household" || target.owner_user_id == rec.owner_user_id,
                    };
                if !ok {
                    return Err(unknown());
                }
            }
        }
        return Ok(None);
    }
    let rt = draftable(s, record_type, target.is_some())?;
    let Some(tid) = target else { return Ok(None) };
    if uuid::Uuid::parse_str(tid).is_err() {
        return Err(ApiError::NotFound);
    }
    let rec = records::load(tx, rt, &tid.to_ascii_lowercase())?.ok_or(ApiError::NotFound)?;
    if rec.household_id != h.id || !records::can_see(tx, caller, &rec)? {
        return Err(ApiError::NotFound);
    }
    for k in content.keys() {
        let ok = rt.field(k).map(|f| !f.derived).unwrap_or(false)
            || k == "links"
            || k == "visibility"
            || rt.hooks.extra_keys().contains(&k.as_str());
        if !ok {
            return Err(ApiError::Validation(format!("{k} can't be changed")));
        }
    }
    Ok(Some(rec.version))
}

async fn create_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(slug): Path<String>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let record_type = b.get("record_type").and_then(Value::as_str).ok_or(ApiError::Validation("record_type".into()))?.to_string();
    let target = match b.get("target_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) => Some(t.to_ascii_lowercase()),
        _ => return Err(ApiError::Validation("target_id".into())),
    };
    let content = match b.get("content") {
        Some(Value::Object(m)) => m.clone(),
        None => Map::new(),
        _ => return Err(ApiError::Validation("content".into())),
    };
    let note = note_of(&b)?;
    let text = Value::Object(content.clone()).to_string();
    if text.len() > max_draft(&s, &record_type) {
        return Err(ApiError::TooLarge);
    }
    let st = s.clone();
    let v = s
        .db
        .write(move |tx| -> ApiResult<Value> {
            let h = household_tx(tx, &caller, &slug)?;
            if !h.role.writes() && !caller.is_agent() {
                return Err(ApiError::Forbidden);
            }
            let base = check_new_draft(tx, &st, &caller, &h, &record_type, target.as_deref(), &content)?;
            let id = crate::util::new_id();
            let now = st.now();
            let (by, by_token) = if caller.is_agent() { (Some(caller.provenance()), caller.token_id.clone()) } else { (None, None) };
            tx.execute(
                "INSERT INTO drafts (id, user_id, household_id, record_type, target_id, base_version, content_json, drafted_by, drafted_by_token_id, note, created_utc, updated_utc)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
                params![id, caller.user_id, h.id, record_type, target, base, text, by, by_token, note, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => ApiError::Conflict,
                e => e.into(),
            })?;
            Ok(tx.query_row(&format!("SELECT {COLS} FROM drafts WHERE id = ?1"), [&id], draft_json)?)
        })
        .await?;
    Ok((StatusCode::CREATED, Json(v)).into_response())
}

async fn put_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path((slug, id)): Path<(String, String)>, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let content = match b.get("content") {
        Some(Value::Object(m)) => m.clone(),
        _ => return Err(ApiError::Validation("content".into())),
    };
    let note = note_of(&b)?;
    let st = s.clone();
    let v = s
        .db
        .write(move |tx| -> ApiResult<Value> {
            let h = household_tx(tx, &caller, &slug)?;
            let (rt, target, _, _, _, old_note) = own_draft(tx, &caller, &h, &id)?;
            check_new_draft(tx, &st, &caller, &h, &rt, target.as_deref(), &content)?;
            let text = Value::Object(content).to_string();
            if text.len() > max_draft(&st, &rt) {
                return Err(ApiError::TooLarge);
            }
            tx.execute(
                "UPDATE drafts SET content_json = ?2, note = ?3, updated_utc = ?4 WHERE id = ?1",
                params![id, text, note.or(old_note), st.now()],
            )?;
            Ok(tx.query_row(&format!("SELECT {COLS} FROM drafts WHERE id = ?1"), [&id], draft_json)?)
        })
        .await?;
    Ok(Json(v).into_response())
}

async fn delete_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path((slug, id)): Path<(String, String)>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    s.db
        .write(move |tx| -> ApiResult<()> {
            let h = household_tx(tx, &caller, &slug)?;
            own_draft(tx, &caller, &h, &id)?;
            tx.execute("DELETE FROM drafts WHERE id = ?1", [&id])?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Approve: write the record with every check the direct route runs, then delete the draft. Any
/// failure keeps the draft and writes nothing (one transaction).
async fn done_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path((slug, id)): Path<(String, String)>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let st = s.clone();
    let v = s.db.write(move |tx| approve(tx, &st, &caller, &slug, &id)).await?;
    Ok(Json(v).into_response())
}

pub fn approve(tx: &Transaction<'_>, s: &State, caller: &Caller, slug: &str, id: &str) -> ApiResult<Value> {
    let h = household_tx(tx, caller, slug)?;
    let (record_type, target, base, content, by, note) = own_draft(tx, caller, &h, id)?;
    if !h.role.writes() {
        return Err(ApiError::Forbidden);
    }
    let content: Map<String, Value> = match serde_json::from_str(&content) {
        Ok(Value::Object(m)) => m,
        _ => return Err(ApiError::BadRequest(bad::BODY)),
    };
    let (result, rtype, rid) = if record_type == "link" {
        let unknown = || ApiError::Validation("unknown record reference".into());
        let from = content.get("from_ref").and_then(Value::as_str).ok_or_else(unknown)?;
        let to = content.get("to_ref").and_then(Value::as_str).ok_or_else(unknown)?.to_string();
        let rel = crate::interop::relation(content.get("relation"))?;
        let remove = content.get("remove").and_then(Value::as_bool).unwrap_or(false);
        let (rt, rec) = records::resolve_ref(tx, s, caller, from)?.ok_or_else(unknown)?;
        if rec.household_id != h.id {
            return Err(unknown());
        }
        if !(rec.owner_user_id == caller.user_id
            || (s.app.edit_policy == records::EditPolicy::HouseholdContributors && rec.visibility == "household"))
        {
            return Err(ApiError::Forbidden);
        }
        if remove {
            crate::interop::remove_link_tx(tx, rt, &rec, &to, &rel)?;
        } else {
            crate::interop::add_link_tx(tx, s, caller, rt, &rec, &to, &rel)?;
        }
        (json!({"ref": to, "relation": rel, "from_ref": from, "removed": remove}), rt.name, rec.id.clone())
    } else {
        let rt = draftable(s, &record_type, target.is_some())?;
        match target {
            None => {
                let rec = match records::create(tx, s, caller, &h, rt, content)? {
                    Created::New(r) | Created::Existing(r) => r,
                };
                (records::to_json(tx, s, caller, rt, &rec, &h.slug)?, rt.name, rec.id)
            }
            Some(tid) => {
                let rec = records::load(tx, rt, &tid)?.ok_or(ApiError::NotFound)?;
                if rec.household_id != h.id || !records::can_see(tx, caller, &rec)? {
                    return Err(ApiError::NotFound);
                }
                let r = records::edit(tx, s, caller, &h, rt, &rec, content, base.unwrap_or(-1))?;
                (records::to_json(tx, s, caller, rt, &r, &h.slug)?, rt.name, r.id)
            }
        }
    };
    if by.is_some() {
        tx.execute(
            "INSERT INTO approvals (id, household_id, record_type, record_id, drafted_by, note, approved_by, approved_utc)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![crate::util::new_id(), h.id, rtype, rid, by, note, caller.provenance(), s.now()],
        )?;
    }
    tx.execute("DELETE FROM drafts WHERE id = ?1", [id])?;
    Ok(result)
}
