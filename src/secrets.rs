//! Stored secrets (B §9; TS §10.1): `secrets/server.key`, HKDF-derived XChaCha20-Poly1305, blobs
//! bound to their row, `needs_reentry` instead of failure, offline rotation with crash recovery.

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use axum::body::Bytes;
use axum::extract::{Path as AxPath, State as AxState};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::db::DbError;
use crate::error::{ApiError, ApiResult};
use crate::routes::{json_object, Access, Ctx, RouteTable};
use crate::server::State;

struct Key {
    enc: [u8; 32],
    kid: [u8; 8],
}

impl Drop for Key {
    fn drop(&mut self) {
        self.enc.zeroize();
    }
}

fn derive(app: &str, raw: &[u8]) -> Key {
    let hk = Hkdf::<Sha256>::new(None, raw);
    let mut enc = [0u8; 32];
    hk.expand(format!("{app}:secrets:v1:aead").as_bytes(), &mut enc).expect("hkdf 32");
    let mut kid = [0u8; 8];
    hk.expand(format!("{app}:secrets:v1:kid").as_bytes(), &mut kid).expect("hkdf 8");
    Key { enc, kid }
}

/// The server's key, or none (tests without a data folder, or a key that couldn't be read).
pub struct Secrets {
    app: String,
    key: RwLock<Option<Key>>,
}

/// Associated data for a credential row.
pub fn credential_ad(id: &str, owner: Option<&str>, household: Option<&str>, kind: &str) -> Vec<u8> {
    let mut v = b"credentials:v1".to_vec();
    for part in [id, owner.unwrap_or(""), household.unwrap_or(""), kind] {
        v.push(0);
        v.extend_from_slice(part.as_bytes());
    }
    v
}

/// Associated data for a notification channel row.
pub fn channel_ad(id: &str, user: &str, kind: &str) -> Vec<u8> {
    let mut v = b"notification_channels:v1".to_vec();
    for part in [id, user, kind] {
        v.push(0);
        v.extend_from_slice(part.as_bytes());
    }
    v
}

fn seal_with(k: &Key, ad: &[u8], plain: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new_from_slice(&k.enc).expect("32-byte key");
    let nonce: [u8; 24] = rand::random();
    let ct = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: ad }).expect("seal");
    let mut out = Vec::with_capacity(1 + 8 + 24 + ct.len());
    out.push(1);
    out.extend_from_slice(&k.kid);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

fn open_with(k: &Key, ad: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 1 + 8 + 24 + 16 || blob[0] != 1 || blob[1..9] != k.kid {
        return None;
    }
    let cipher = XChaCha20Poly1305::new_from_slice(&k.enc).ok()?;
    cipher.decrypt(XNonce::from_slice(&blob[9..33]), Payload { msg: &blob[33..], aad: ad }).ok()
}

fn blob_kid(blob: &[u8]) -> Option<[u8; 8]> {
    (blob.len() >= 9 && blob[0] == 1).then(|| blob[1..9].try_into().expect("8"))
}

impl Secrets {
    /// No key: every seal fails and every open answers "needs re-entry".
    pub fn none(app: &str) -> Self {
        Secrets { app: app.to_string(), key: RwLock::new(None) }
    }

    /// A key held in memory only (tests).
    pub fn ephemeral(app: &str) -> Self {
        let raw: [u8; 32] = rand::random();
        Secrets { app: app.to_string(), key: RwLock::new(Some(derive(app, &raw))) }
    }

    /// Load `secrets/server.key`, running crash recovery first; generate one only when no key file
    /// of any kind exists.
    pub fn load(app: &str, dir: &Path, conn: &Connection) -> std::io::Result<Self> {
        recover(app, dir, conn)?;
        let path = dir.join("server.key");
        if !path.exists() {
            let raw: [u8; 32] = rand::random();
            crate::data::atomic_write(&path, &raw, 0o600)?;
        }
        let mut raw = std::fs::read(&path)?;
        if raw.len() != 32 {
            raw.zeroize();
            return Err(std::io::Error::other("server.key is not 32 bytes"));
        }
        let k = derive(app, &raw);
        raw.zeroize();
        Ok(Secrets { app: app.to_string(), key: RwLock::new(Some(k)) })
    }

    pub fn seal(&self, ad: &[u8], plain: &[u8]) -> Result<Vec<u8>, &'static str> {
        let g = self.key.read().unwrap();
        let k = g.as_ref().ok_or("no server key")?;
        Ok(seal_with(k, ad, plain))
    }

    /// `None` means "needs re-entry": wrong key, moved blob, bad envelope.
    pub fn open(&self, ad: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
        let g = self.key.read().unwrap();
        open_with(g.as_ref()?, ad, blob)
    }

    pub fn seal_credential(&self, id: &str, owner: Option<&str>, household: Option<&str>, kind: &str, secret: &str) -> Result<Vec<u8>, &'static str> {
        self.seal(&credential_ad(id, owner, household, kind), secret.as_bytes())
    }

    pub fn open_credential(&self, id: &str, owner: Option<&str>, household: Option<&str>, kind: &str, blob: &[u8]) -> Option<String> {
        self.open(&credential_ad(id, owner, household, kind), blob).and_then(|b| String::from_utf8(b).ok())
    }

    pub fn app(&self) -> &str {
        &self.app
    }
}

/// Every encrypted blob: (table, id, ad, blob).
fn all_blobs(conn: &Connection) -> rusqlite::Result<Vec<(&'static str, String, Vec<u8>, Vec<u8>)>> {
    let mut out = vec![];
    let mut st = conn.prepare("SELECT id, owner_user_id, household_id, kind, secret_encrypted FROM credentials")?;
    let rows = st.query_map([], |r| {
        let id: String = r.get(0)?;
        let o: Option<String> = r.get(1)?;
        let h: Option<String> = r.get(2)?;
        let k: String = r.get(3)?;
        Ok(("credentials", id.clone(), credential_ad(&id, o.as_deref(), h.as_deref(), &k), r.get::<_, Vec<u8>>(4)?))
    })?;
    for r in rows {
        out.push(r?);
    }
    let mut st = conn.prepare("SELECT id, user_id, kind, config_encrypted FROM notification_channels")?;
    let rows = st.query_map([], |r| {
        let id: String = r.get(0)?;
        let u: String = r.get(1)?;
        let k: String = r.get(2)?;
        Ok(("notification_channels", id.clone(), channel_ad(&id, &u, &k), r.get::<_, Vec<u8>>(3)?))
    })?;
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn read_key(app: &str, p: &Path) -> std::io::Result<Option<Key>> {
    if !p.exists() {
        return Ok(None);
    }
    let mut raw = std::fs::read(p)?;
    if raw.len() != 32 {
        raw.zeroize();
        return Ok(None);
    }
    let k = derive(app, &raw);
    raw.zeroize();
    Ok(Some(k))
}

/// Crash recovery (TS §10.1, "Startup after a crash"). Never deletes a key a row still uses, and
/// runs before any key is generated.
pub fn recover(app: &str, dir: &Path, conn: &Connection) -> std::io::Result<()> {
    let cur = dir.join("server.key");
    let next = dir.join("server.key.next");
    let prev = dir.join("server.key.prev");
    let kids: Vec<[u8; 8]> = all_blobs(conn)
        .map_err(|e| std::io::Error::other(e.to_string()))?
        .iter()
        .filter_map(|(_, _, _, b)| blob_kid(b))
        .collect();
    let used = |k: &Option<Key>| k.as_ref().map(|k| kids.contains(&k.kid)).unwrap_or(false);
    let next_k = read_key(app, &next)?;
    if next_k.is_some() {
        if used(&next_k) {
            // The rows were re-encrypted: finish the renames.
            if cur.exists() {
                std::fs::rename(&cur, &prev)?;
                crate::data::fsync_dir(dir)?;
            }
            std::fs::rename(&next, &cur)?;
            crate::data::fsync_dir(dir)?;
        } else {
            std::fs::remove_file(&next)?;
            crate::data::fsync_dir(dir)?;
        }
    }
    if !cur.exists() && prev.exists() {
        // A crash between the two renames with nothing re-encrypted under .next: .prev is current.
        std::fs::rename(&prev, &cur)?;
        crate::data::fsync_dir(dir)?;
    }
    let prev_k = read_key(app, &prev)?;
    if prev_k.is_some() && !used(&prev_k) {
        std::fs::remove_file(&prev)?;
        crate::data::fsync_dir(dir)?;
    }
    Ok(())
}

/// Offline rotation (TS §10.1 steps 1–4). The caller holds the data-folder lock. Rows that don't
/// open under the current key are left as they are (they stay "needs re-entry").
pub fn rotate(app: &str, dir: &Path, conn: &mut Connection) -> Result<usize, String> {
    recover(app, dir, conn).map_err(|e| e.to_string())?;
    let cur = read_key(app, &dir.join("server.key")).map_err(|e| e.to_string())?.ok_or("no server.key")?;
    let next_path = dir.join("server.key.next");
    let raw: [u8; 32] = rand::random();
    crate::data::atomic_write(&next_path, &raw, 0o600).map_err(|e| e.to_string())?;
    let next = derive(app, &raw);
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let mut n = 0;
    for (table, id, ad, blob) in all_blobs(&tx).map_err(|e| e.to_string())? {
        if let Some(plain) = open_with(&cur, &ad, &blob) {
            let new = seal_with(&next, &ad, &plain);
            let col = if table == "credentials" { "secret_encrypted" } else { "config_encrypted" };
            tx.execute(&format!("UPDATE {table} SET {col} = ?2 WHERE id = ?1"), params![id, new]).map_err(|e| e.to_string())?;
            n += 1;
        }
    }
    tx.commit().map_err(|e| e.to_string())?;
    let cur_p = dir.join("server.key");
    let prev_p = dir.join("server.key.prev");
    std::fs::rename(&cur_p, &prev_p).map_err(|e| e.to_string())?;
    crate::data::fsync_dir(dir).map_err(|e| e.to_string())?;
    std::fs::rename(&next_path, &cur_p).map_err(|e| e.to_string())?;
    crate::data::fsync_dir(dir).map_err(|e| e.to_string())?;
    Ok(n)
}

/// Counts of rows that can't be decrypted with the current key (the startup warning).
pub fn undecryptable(s: &Secrets, conn: &Connection) -> (usize, usize) {
    let mut c = 0;
    let mut m = 0;
    if let Ok(blobs) = all_blobs(conn) {
        for (table, _, ad, blob) in blobs {
            if s.open(&ad, &blob).is_none() {
                if table == "credentials" {
                    c += 1;
                } else {
                    m += 1;
                }
            }
        }
    }
    (c, m)
}

pub fn key_dir(data: &Path) -> PathBuf {
    data.join("secrets")
}

// ---- /admin/credentials ----

pub fn register(t: &mut RouteTable) {
    t.add(Method::GET, "/admin/credentials", Access::Admin, list_route);
    t.add(Method::POST, "/admin/credentials", Access::Admin, create_route);
    t.add(Method::PUT, "/admin/credentials/{id}", Access::Admin, put_route);
    t.add(Method::DELETE, "/admin/credentials/{id}", Access::Admin, delete_route);
}

fn cred_json(s: &State, id: &str, kind: &str, label: &str, created: &str, last: Option<String>, blob: &[u8]) -> Value {
    let ok = s.secrets.open(&credential_ad(id, None, None, kind), blob).is_some();
    json!({"id": id, "kind": kind, "label": label, "created_utc": created, "last_used_utc": last, "needs_reentry": !ok})
}

async fn list_route(AxState(s): AxState<State>) -> ApiResult<Response> {
    let st = s.clone();
    let rows = s
        .db
        .read(move |tx| -> Result<Vec<Value>, DbError> {
            let mut q = tx.prepare(
                "SELECT id, kind, label, created_utc, last_used_utc, secret_encrypted FROM credentials WHERE owner_user_id IS NULL ORDER BY kind, label",
            )?;
            let v = q
                .query_map([], |r| {
                    Ok(cred_json(&st, &r.get::<_, String>(0)?, &r.get::<_, String>(1)?, &r.get::<_, String>(2)?, &r.get::<_, String>(3)?, r.get(4)?, &r.get::<_, Vec<u8>>(5)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(v)
        })
        .await?;
    Ok(Json(json!({"credentials": rows})).into_response())
}

fn kind_ok(k: &str) -> bool {
    !k.is_empty() && k.len() <= 40 && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn check_new(kind: &str, label: &str, secret: &str) -> ApiResult<()> {
    if !kind_ok(kind) {
        return Err(ApiError::Validation("kind".into()));
    }
    if label.is_empty() || label.chars().count() > 100 || crate::util::has_controls(label, false) {
        return Err(ApiError::Validation("label".into()));
    }
    if secret.is_empty() || secret.len() > 8192 {
        return Err(ApiError::Validation("secret".into()));
    }
    Ok(())
}

async fn create_route(AxState(s): AxState<State>, Extension(_ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    let b = json_object(&body)?;
    let kind = b.get("kind").and_then(Value::as_str).unwrap_or("").to_string();
    let label = b.get("label").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let secret = b.get("secret").and_then(Value::as_str).unwrap_or("").to_string();
    check_new(&kind, &label, &secret)?;
    let id = crate::util::new_id();
    let blob = s.secrets.seal_credential(&id, None, None, &kind, &secret).map_err(ApiError::internal)?;
    let now = s.now();
    let (i2, k2, l2, b2, n2) = (id.clone(), kind.clone(), label.clone(), blob.clone(), now.clone());
    s.db
        .write(move |tx| -> Result<(), DbError> {
            tx.execute(
                "INSERT INTO credentials (id, kind, label, secret_encrypted, created_utc) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![i2, k2, l2, b2, n2],
            )?;
            Ok(())
        })
        .await?;
    Ok((StatusCode::CREATED, Json(cred_json(&s, &id, &kind, &label, &now, None, &blob))).into_response())
}

async fn put_route(AxState(s): AxState<State>, AxPath(id): AxPath<String>, body: Bytes) -> ApiResult<Response> {
    let b = json_object(&body)?;
    let secret = b.get("secret").and_then(Value::as_str).unwrap_or("").to_string();
    if secret.is_empty() || secret.len() > 8192 {
        return Err(ApiError::Validation("secret".into()));
    }
    let st = s.clone();
    let v = s
        .db
        .write(move |tx| -> ApiResult<Value> {
            let row: Option<(String, String, String, Option<String>)> = tx
                .query_row(
                    "SELECT kind, label, created_utc, last_used_utc FROM credentials WHERE id = ?1 AND owner_user_id IS NULL",
                    [&id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let (kind, label, created, last) = row.ok_or(ApiError::NotFound)?;
            let blob = st.secrets.seal_credential(&id, None, None, &kind, &secret).map_err(ApiError::internal)?;
            tx.execute("UPDATE credentials SET secret_encrypted = ?2, needs_reentry = 0 WHERE id = ?1", params![id, blob])?;
            Ok(cred_json(&st, &id, &kind, &label, &created, last, &blob))
        })
        .await?;
    Ok(Json(v).into_response())
}

async fn delete_route(AxState(s): AxState<State>, AxPath(id): AxPath<String>) -> ApiResult<Response> {
    let n = s
        .db
        .write(move |tx| -> Result<usize, DbError> { Ok(tx.execute("DELETE FROM credentials WHERE id = ?1 AND owner_user_id IS NULL", [&id])?) })
        .await?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Store a person's own secret in one of their households (B §9), returning its row id. It is sealed
/// to the row, the person, the household and the kind. `/admin/credentials` never shows it; the app
/// that stores it gives the person the routes to manage it.
pub fn store_user_credential(
    tx: &rusqlite::Transaction<'_>,
    s: &State,
    user_id: &str,
    household_id: &str,
    kind: &str,
    label: &str,
    secret: &str,
) -> ApiResult<String> {
    let label = label.trim();
    check_new(kind, label, secret)?;
    let member: Option<i64> = tx
        .query_row("SELECT 1 FROM household_members WHERE household_id = ?1 AND user_id = ?2", [household_id, user_id], |r| r.get(0))
        .optional()?;
    if member.is_none() {
        return Err(ApiError::NotFound);
    }
    let id = crate::util::new_id();
    let blob = s.secrets.seal_credential(&id, Some(user_id), Some(household_id), kind, secret).map_err(ApiError::internal)?;
    tx.execute(
        "INSERT INTO credentials (id, owner_user_id, household_id, kind, label, secret_encrypted, created_utc) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![id, user_id, household_id, kind, label, blob, s.now()],
    )?;
    Ok(id)
}

/// Open a person's own secret for use, recording when. `None` alike for a missing row, one that
/// isn't this person's, household's and kind's, a person no longer in the household, and one that
/// needs re-entry.
pub fn open_user_credential(
    tx: &rusqlite::Transaction<'_>,
    s: &State,
    id: &str,
    user_id: &str,
    household_id: &str,
    kind: &str,
) -> ApiResult<Option<Zeroizing<String>>> {
    let blob: Option<Vec<u8>> = tx
        .query_row(
            "SELECT c.secret_encrypted FROM credentials c
             JOIN household_members m ON m.household_id = c.household_id AND m.user_id = c.owner_user_id
             WHERE c.id = ?1 AND c.owner_user_id = ?2 AND c.household_id = ?3 AND c.kind = ?4",
            params![id, user_id, household_id, kind],
            |r| r.get(0),
        )
        .optional()?;
    let Some(secret) = blob.and_then(|b| s.secrets.open_credential(id, Some(user_id), Some(household_id), kind, &b)) else { return Ok(None) };
    tx.execute("UPDATE credentials SET last_used_utc = ?2 WHERE id = ?1", params![id, s.now()])?;
    Ok(Some(Zeroizing::new(secret)))
}

/// Store the one server-wide secret of this kind in place of any other, or remove it with `None`.
/// For an app's own admin routes; `/admin/credentials` lists it with the rest.
pub fn set_server_credential(tx: &rusqlite::Transaction<'_>, s: &State, kind: &str, label: &str, secret: Option<&str>) -> ApiResult<()> {
    if let Some(secret) = secret {
        check_new(kind, label, secret)?;
    }
    tx.execute("DELETE FROM credentials WHERE owner_user_id IS NULL AND household_id IS NULL AND kind = ?1", [kind])?;
    if let Some(secret) = secret {
        let id = crate::util::new_id();
        let blob = s.secrets.seal_credential(&id, None, None, kind, secret).map_err(ApiError::internal)?;
        tx.execute(
            "INSERT INTO credentials (id, kind, label, secret_encrypted, created_utc) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, kind, label, blob, s.now()],
        )?;
    }
    Ok(())
}

/// A server-wide credential's secret by kind (for app integrations).
pub async fn server_credential(s: &State, kind: &str) -> Option<String> {
    let k = kind.to_string();
    let row = s
        .db
        .read(move |tx| -> Result<Option<(String, Vec<u8>)>, DbError> {
            Ok(tx
                .query_row(
                    "SELECT id, secret_encrypted FROM credentials WHERE owner_user_id IS NULL AND household_id IS NULL AND kind = ?1 ORDER BY created_utc LIMIT 1",
                    [&k],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?)
        })
        .await
        .ok()??;
    s.secrets.open_credential(&row.0, None, None, kind, &row.1)
}
