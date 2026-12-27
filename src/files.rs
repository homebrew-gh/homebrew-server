//! Content-addressed files (B §11; TS §10.6): stored once under `files/ab/cd/<sha256>`, served
//! with the owning record's access check, the type taken from the bytes, never `public`.

use std::io::Write;
use std::path::PathBuf;

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State as AxState};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::json;

use crate::accounts::household_tx;
use crate::error::{ApiError, ApiResult};
use crate::routes::{Access, Ctx, RouteOpts, RouteTable, Scope};
use crate::server::State;

pub const MAX_UPLOAD: usize = 64 * 1024 * 1024;

pub fn register(t: &mut RouteTable) {
    let mut o = RouteOpts::new(Access::Token(Scope::Write));
    o.max_body = MAX_UPLOAD;
    o.binary_body = true;
    t.add_with(Method::POST, "/households/{slug}/files", o, upload_route);
}

/// The served type, from the file's first bytes (TS §10.6's table). `None`: serve as a download.
pub fn detect_type(b: &[u8]) -> Option<&'static str> {
    let starts = |p: &[u8]| b.starts_with(p);
    if starts(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if starts(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if b.len() >= 12 && &b[0..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if b.len() >= 12 && &b[0..4] == b"RIFF" && &b[8..12] == b"WAVE" {
        return Some("audio/wav");
    }
    if b.len() >= 12 && &b[4..8] == b"ftyp" {
        let brand = &b[8..12];
        if [b"heic", b"heix", b"mif1", b"msf1", b"hevc"].iter().any(|x| brand == *x) {
            return Some("image/heic");
        }
        if brand == b"qt  " {
            return Some("video/quicktime");
        }
        if brand == b"M4A " {
            return Some("audio/mp4");
        }
        return Some("video/mp4");
    }
    if starts(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Some("video/webm");
    }
    if starts(b"ID3") || (b.len() >= 2 && b[0] == 0xFF && (b[1] & 0xE0) == 0xE0) {
        return Some("audio/mpeg");
    }
    if starts(b"OggS") {
        return Some("audio/ogg");
    }
    if starts(b"fLaC") {
        return Some("audio/flac");
    }
    if starts(b"%PDF-") {
        return Some("application/pdf");
    }
    None
}

fn blob_path(s: &State, sha: &str) -> Option<PathBuf> {
    let d = s.data.as_ref()?;
    Some(d.files().join(&sha[0..2]).join(&sha[2..4]).join(sha))
}

/// Store bytes (crash-safe) and record the file. Returns (sha256, bytes, type).
pub fn store(s: &State, tx: &Transaction<'_>, bytes: &[u8]) -> ApiResult<(String, i64, String)> {
    let sha = crate::util::sha256_hex(bytes);
    let mime = detect_type(bytes).unwrap_or("application/octet-stream").to_string();
    let path = blob_path(s, &sha).ok_or_else(|| ApiError::internal("no data folder"))?;
    // One that is there but damaged is put right: its name is the hash of what was just sent.
    if !std::fs::read(&path).is_ok_and(|have| have == bytes) {
        let data = s.data.as_ref().expect("checked");
        let tmp = data.staging().join(format!("upload-{}", crate::util::new_id()));
        {
            let mut f = std::fs::OpenOptions::new().create_new(true).write(true).open(&tmp).map_err(ApiError::internal)?;
            f.write_all(bytes).map_err(ApiError::internal)?;
            f.sync_all().map_err(ApiError::internal)?;
        }
        let dir = path.parent().expect("parent");
        std::fs::create_dir_all(dir).map_err(ApiError::internal)?;
        std::fs::rename(&tmp, &path).map_err(ApiError::internal)?;
        crate::data::fsync_dir(dir).map_err(ApiError::internal)?;
    }
    tx.execute(
        "INSERT INTO files (sha256, bytes, detected_type, created_utc) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(sha256) DO NOTHING",
        params![sha, bytes.len() as i64, mime, s.now()],
    )?;
    Ok((sha, bytes.len() as i64, mime))
}

/// Whether `user` uploaded `sha` into `household` (and the upload hasn't expired): a record may
/// name only such a file, or one it already names.
pub fn uploaded_by(tx: &Transaction<'_>, sha: &str, user: &str, household: &str) -> rusqlite::Result<bool> {
    Ok(tx
        .query_row(
            "SELECT 1 FROM file_uploads WHERE sha256 = ?1 AND user_id = ?2 AND household_id = ?3",
            params![sha, user, household],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

pub fn file_meta(tx: &Transaction<'_>, sha: &str) -> rusqlite::Result<Option<(i64, String)>> {
    tx.query_row("SELECT bytes, detected_type FROM files WHERE sha256 = ?1", [sha], |r| Ok((r.get(0)?, r.get(1)?))).optional()
}

type Q = Query<std::collections::HashMap<String, String>>;

async fn upload_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(slug): Path<String>, Query(q): Q, body: Bytes) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    if body.is_empty() {
        return Err(ApiError::Validation("file".into()));
    }
    if let Some(e) = q.get("expect_sha256") {
        let e = e.to_ascii_lowercase();
        if e.len() != 64 || !e.bytes().all(|b| b.is_ascii_hexdigit()) || e != crate::util::sha256_hex(&body) {
            return Err(ApiError::Validation("sha256".into()));
        }
    }
    let st = s.clone();
    let (status, v) = s
        .db
        .write(move |tx| -> ApiResult<(StatusCode, serde_json::Value)> {
            let h = household_tx(tx, &caller, &slug)?;
            if !h.role.writes() {
                return Err(ApiError::Forbidden);
            }
            let sha = crate::util::sha256_hex(&body);
            let again = uploaded_by(tx, &sha, &caller.user_id, &h.id)?;
            let (sha, bytes, mime) = store(&st, tx, &body)?;
            tx.execute(
                "INSERT INTO file_uploads (sha256, household_id, user_id, uploaded_utc) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(sha256, household_id, user_id) DO UPDATE SET uploaded_utc = excluded.uploaded_utc",
                params![sha, h.id, caller.user_id, st.now()],
            )?;
            Ok((if again { StatusCode::OK } else { StatusCode::CREATED }, json!({"sha256": sha, "bytes": bytes, "mime": mime})))
        })
        .await?;
    Ok((status, Json(v)).into_response())
}

/// Serve a stored file once the app's route has checked access. `private` picks `no-store`.
pub fn respond(s: &State, sha: &str, private: bool, download_name: Option<&str>) -> Response {
    let not_found = || ApiError::NotFound.into_response();
    let Some(path) = blob_path(s, sha) else { return not_found() };
    let Ok(bytes) = std::fs::read(&path) else { return not_found() };
    if crate::util::sha256_hex(&bytes) != sha {
        tracing::error!("file {sha} does not match its hash");
        return not_found();
    }
    let mut resp = Response::new(Body::from(bytes.clone()));
    let h = resp.headers_mut();
    match detect_type(&bytes) {
        Some(t) => {
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(t));
        }
        None => {
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
            let name = download_name.map(|n| n.replace(['"', '\\', '\r', '\n'], "_")).unwrap_or_else(|| "file".into());
            if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
                h.insert(header::CONTENT_DISPOSITION, v);
            }
        }
    }
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("content-security-policy", HeaderValue::from_static("sandbox; default-src 'none'"));
    h.insert(header::VARY, HeaderValue::from_static("Authorization, Cookie"));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if private { "private, no-store" } else { "private, no-cache" }),
    );
    resp
}

/// Files nothing refers to and nobody uploaded in the last day. Their rows are deleted here; the
/// caller removes the blobs after commit.
pub fn orphans(tx: &Transaction<'_>, s: &State) -> rusqlite::Result<Vec<String>> {
    let mut refs = String::new();
    for (table, col) in &s.app.file_refs {
        refs.push_str(&format!(" AND sha256 NOT IN (SELECT {col} FROM {table} WHERE {col} IS NOT NULL)"));
    }
    let sql = format!("SELECT sha256 FROM files WHERE sha256 NOT IN (SELECT sha256 FROM file_uploads){refs}");
    let mut st = tx.prepare(&sql)?;
    let shas: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    for s in &shas {
        tx.execute("DELETE FROM files WHERE sha256 = ?1", [s])?;
    }
    Ok(shas)
}

pub fn remove_blob(s: &State, sha: &str) {
    if let Some(p) = blob_path(s, sha) {
        let _ = std::fs::remove_file(&p);
    }
}
