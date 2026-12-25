//! Backups, restore, check and export (B §13).

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Value};

use crate::auth::{Caller, CallerKind};
use crate::jobs::{JobCtx, JobError};
use crate::routes::Scope;
use crate::server::State;

/// The nightly copy's name for `date` (`YYYY-MM-DD`).
pub fn nightly_name(app: &str, date: &str) -> String {
    format!("{app}-{date}.db")
}

/// The nightly copy for `date`: made once per date (a retried job finds it done), then the newest
/// `kept` nightly copies are kept (pre-migration and manual copies are never pruned here).
pub fn backup_now(s: &State, date: &str) -> Result<PathBuf, String> {
    let data = s.data.as_ref().ok_or("no data folder")?;
    let dest = data.backups().join(nightly_name(s.app.name, date));
    if dest.exists() {
        return Ok(dest);
    }
    copy_into(s, &dest)?;
    prune(&data.backups(), s.app.name, s.cfg.backups_kept);
    Ok(dest)
}

/// `backup` from the CLI: always a fresh copy, `<app>-manual-<UTC time>.db`.
pub fn backup_manual(s: &State) -> Result<PathBuf, String> {
    let data = s.data.as_ref().ok_or("no data folder")?;
    let t = s.clock.now();
    let stamp = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    );
    let dest = data.backups().join(format!("{}-manual-{stamp}.db", s.app.name));
    if dest.exists() {
        return Err(format!("{} already exists", dest.display()));
    }
    copy_into(s, &dest)?;
    Ok(dest)
}

fn copy_into(s: &State, dest: &Path) -> Result<(), String> {
    let data = s.data.as_ref().ok_or("no data folder")?;
    let name = dest.file_name().and_then(|n| n.to_str()).ok_or("bad backup name")?;
    let tmp = data.backups().join(format!(".{name}.partial"));
    let _ = std::fs::remove_file(&tmp);
    s.db.copy_to(&tmp).map_err(|e| e.to_string())?;
    let f = std::fs::File::open(&tmp).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dest).map_err(|e| e.to_string())?;
    crate::data::fsync_dir(&data.backups()).map_err(|e| e.to_string())?;
    Ok(())
}

fn prune(dir: &Path, app: &str, kept: usize) {
    let prefix = format!("{app}-");
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut nightly: Vec<String> = rd
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| {
            n.starts_with(&prefix)
                && n.ends_with(".db")
                && n[prefix.len()..n.len() - 3].len() == 10
                && n[prefix.len()..n.len() - 3].bytes().all(|b| b.is_ascii_digit() || b == b'-')
        })
        .collect();
    nightly.sort();
    while nightly.len() > kept.max(1) {
        let n = nightly.remove(0);
        let _ = std::fs::remove_file(dir.join(n));
    }
}

pub async fn backup_job(ctx: JobCtx) -> Result<(), JobError> {
    let s = ctx.state.clone();
    let date = ctx.payload["date"].as_str().map(str::to_string).unwrap_or_else(|| s.today());
    let s2 = s.clone();
    let d2 = date.clone();
    let r = tokio::task::spawn_blocking(move || backup_now(&s2, &d2)).await.map_err(|e| JobError::Transient(e.to_string()))?;
    match r {
        Ok(_) => Ok(()),
        Err(e) => {
            tracing::error!("backup failed: {e}");
            if ctx.attempts >= 3 {
                let st = s.clone();
                let _ = s
                    .db
                    .write(move |tx| -> Result<(), crate::db::DbError> {
                        crate::notify::emit_admins(tx, &st, crate::notify::BACKUP_FAILURE, &date, "Last night's backup failed. Check the server log.")?;
                        Ok(())
                    })
                    .await;
                Err(JobError::Permanent("backup failed".into()))
            } else {
                Err(JobError::Transient("backup failed".into()))
            }
        }
    }
}

/// `restore <file>`: the server must be stopped (the caller holds the data lock). The current
/// database is kept as `<app>-before-restore-<time>.db`; the restored one starts a new
/// `sync_epoch`, so every client resyncs (B §7).
pub fn restore(data: &crate::data::DataDir, from: &Path) -> Result<(), String> {
    if !from.is_file() {
        return Err(format!("{} does not exist", from.display()));
    }
    {
        let c = Connection::open_with_flags(from, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
        let ok: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0)).map_err(|e| e.to_string())?;
        if ok != "ok" {
            return Err(format!("{} fails its integrity check", from.display()));
        }
    }
    let db = data.db_path();
    let stamp = time::OffsetDateTime::now_utc().unix_timestamp();
    if db.exists() {
        // Fold the WAL in first, so the kept copy is complete (a killed server leaves committed
        // writes in the WAL).
        let c = Connection::open(&db).map_err(|e| e.to_string())?;
        c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())).map_err(|e| e.to_string())?;
        drop(c);
        std::fs::rename(&db, data.backups().join(format!("{}-before-restore-{stamp}.db", data.app()))).map_err(|e| e.to_string())?;
        for ext in ["-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{ext}", db.display()));
            let _ = std::fs::remove_file(p);
        }
    }
    let tmp = data.root().join(format!(".{}.restore", data.app()));
    std::fs::copy(from, &tmp).map_err(|e| e.to_string())?;
    std::fs::File::open(&tmp).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &db).map_err(|e| e.to_string())?;
    crate::data::fsync_dir(data.root()).map_err(|e| e.to_string())?;
    let c = Connection::open(&db).map_err(|e| e.to_string())?;
    crate::db::rotate_sync_epoch(&c).map_err(|e| e.to_string())?;
    Ok(())
}

/// `check`: integrity, foreign keys, and files whose bytes don't match their names. Returns the
/// report lines and whether everything passed.
pub fn check(s: &State) -> (Vec<String>, bool) {
    let mut out = vec![];
    let mut ok = true;
    s.db.with_conn(|c| {
        match c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)) {
            Ok(v) if v == "ok" => out.push("database integrity: ok".into()),
            Ok(v) => {
                ok = false;
                out.push(format!("database integrity: {v}"));
            }
            Err(e) => {
                ok = false;
                out.push(format!("database integrity: {e}"));
            }
        }
        let fk: i64 = c.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0)).unwrap_or(-1);
        if fk != 0 {
            ok = false;
        }
        out.push(format!("foreign key problems: {fk}"));
        let (cred, ch) = crate::secrets::undecryptable(&s.secrets, c);
        out.push(format!("stored secrets needing re-entry: {cred} credentials, {ch} channels"));
        let shas: Vec<String> = c
            .prepare("SELECT sha256 FROM files")
            .and_then(|mut st| st.query_map([], |r| r.get(0))?.collect())
            .unwrap_or_default();
        let mut bad = 0;
        if let Some(d) = &s.data {
            for sha in &shas {
                let p = d.files().join(&sha[0..2]).join(&sha[2..4]).join(sha);
                match std::fs::read(&p) {
                    Ok(b) if crate::util::sha256_hex(&b) == *sha => {}
                    _ => bad += 1,
                }
            }
        }
        if bad > 0 {
            ok = false;
        }
        out.push(format!("files: {} stored, {bad} missing or damaged", shas.len()));
        for f in &s.app.checks {
            match f(s, c) {
                Ok(problems) => {
                    if !problems.is_empty() {
                        ok = false;
                    }
                    out.extend(problems);
                }
                Err(e) => {
                    ok = false;
                    out.push(format!("app check failed: {e}"));
                }
            }
        }
    });
    (out, ok)
}

/// A caller standing for the person themself (export, reclaim).
pub fn person_caller(c: &Connection, user_id: &str) -> rusqlite::Result<Option<Caller>> {
    c.query_row("SELECT id, username, role FROM users WHERE id = ?1 AND status = 'active'", [user_id], |r| {
        Ok(Caller {
            user_id: r.get(0)?,
            username: r.get(1)?,
            is_admin: r.get::<_, String>(2)? == "admin",
            kind: CallerKind::Session,
            token_id: None,
            scopes: vec![Scope::Read, Scope::Draft, Scope::Write],
            households: None,
            vis_private: true,
            vis_household: true,
            pubkey: None,
            nip98_payload: false,
            trusted_device_id: None,
            via_cookie: false,
        })
    })
    .optional()
}

fn collect_shas(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "sha256" {
                    if let Some(s) = x.as_str() {
                        if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                            out.push(s.to_string());
                        }
                    }
                }
                collect_shas(x, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_shas(x, out)),
        _ => {}
    }
}

/// `export <username> <dir>`: everything the person may see, as plain JSON plus the files it names.
/// Never secrets, tokens, channel settings or other people's private records.
pub async fn export(s: &State, username: &str, out: &Path) -> Result<usize, String> {
    if out.exists() && std::fs::read_dir(out).map(|mut d| d.next().is_some()).unwrap_or(true) {
        return Err(format!("{} must be a new or empty folder", out.display()));
    }
    std::fs::create_dir_all(out.join("files")).map_err(|e| e.to_string())?;
    let st = s.clone();
    let uname = username.to_string();
    let doc = s
        .db
        .read(move |tx| -> Result<Value, crate::util::Msg> {
            let uid: String = tx
                .query_row("SELECT id FROM users WHERE username = ?1", [&uname], |r| r.get(0))
                .optional()
                .map_err(|e| e.to_string())?
                .ok_or("no such user")?;
            let caller = person_caller(tx, &uid).map_err(|e| e.to_string())?.ok_or("account is not active")?;
            let mut hs = vec![];
            let mut st2 = tx
                .prepare("SELECT h.id, h.slug, h.title, m.role FROM household_members m JOIN households h ON h.id = m.household_id WHERE m.user_id = ?1 ORDER BY h.slug")
                .map_err(|e| e.to_string())?;
            let rows: Vec<(String, String, String, String)> = st2
                .query_map([&uid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .map_err(|e| e.to_string())?
                .collect::<Result<_, _>>()
                .map_err(|e| e.to_string())?;
            for (hid, slug, title, role) in rows {
                let mut recs = serde_json::Map::new();
                for rt in &st.app.records {
                    let (vis, mut p) = crate::records::visible_clause(&caller);
                    p.insert(0, rusqlite::types::Value::Text(hid.clone()));
                    let cols = rt.select_cols().split(", ").map(|c| format!("r.{c}")).collect::<Vec<_>>().join(", ");
                    let sql = format!("SELECT {cols} FROM {} r WHERE r.household_id = ?1 AND {vis} ORDER BY r.created_utc, r.id", rt.table);
                    let mut q = tx.prepare(&sql).map_err(|e| e.to_string())?;
                    let list: Vec<crate::records::Record> = q
                        .query_map(rusqlite::params_from_iter(p.iter()), |r| crate::records::row_to_record(rt, r))
                        .map_err(|e| e.to_string())?
                        .collect::<Result<_, _>>()
                        .map_err(|e| e.to_string())?;
                    let mut arr = vec![];
                    for rec in list {
                        if crate::records::can_see_ignoring_delete(tx, &caller, &rec).map_err(|e| e.to_string())? {
                            arr.push(crate::records::to_json(tx, &st, &caller, rt, &rec, &slug).map_err(|e| e.to_string())?);
                        }
                    }
                    recs.insert(rt.list_key(), Value::Array(arr));
                }
                hs.push(json!({"slug": slug, "title": title, "role": role, "records": recs}));
            }
            Ok(json!({
                "app": st.app.name,
                "version": st.app.version,
                "exported_utc": st.now(),
                "username": uname,
                "households": hs,
            }))
        })
        .await.map_err(|e| e.0)?;
    let mut shas = vec![];
    collect_shas(&doc, &mut shas);
    shas.sort();
    shas.dedup();
    if let Some(d) = &s.data {
        for sha in &shas {
            let p = d.files().join(&sha[0..2]).join(&sha[2..4]).join(sha);
            if p.is_file() {
                std::fs::copy(&p, out.join("files").join(sha)).map_err(|e| e.to_string())?;
            }
        }
    }
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    std::fs::write(out.join("export.json"), text).map_err(|e| e.to_string())?;
    Ok(shas.len())
}
