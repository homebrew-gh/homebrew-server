//! The store (BACKEND §2, §14): SQLite in WAL mode, numbered forward-only migrations, and the
//! server-wide counters in `server_meta`.
//!
//! One connection, serialized behind a mutex, as TimeStamp does: every write transaction is
//! `BEGIN IMMEDIATE`, so change numbers taken inside a transaction are always committed in order.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("the database was written by a newer version (it has migration {0}); upgrade the server")]
    NewerDatabase(String),
    #[error("migration {id} failed: {source}")]
    Migration { id: String, source: rusqlite::Error },
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

/// One migration. IDs sort in application order within their list; the crate's list (`hs_…`)
/// always runs before the app's (`app_…`).
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub id: &'static str,
    pub sql: &'static str,
}

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    path: PathBuf,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db").field("path", &self.path).finish()
    }
}

fn open_conn(path: &Path) -> Result<Connection, DbError> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(conn)
}

impl Db {
    /// Open (creating if needed) the database at `path`, refuse one newer than this binary, copy it
    /// to `backup_dir` before applying any migration to an existing database, apply pending
    /// migrations, and seed `server_meta`.
    pub fn open(
        path: &Path,
        app: &str,
        app_migrations: &[Migration],
        backup_dir: Option<&Path>,
    ) -> Result<Self, DbError> {
        let existed = path.exists();
        {
            // Tighten permissions before SQLite writes anything.
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(path)?;
        }
        let mut conn = open_conn(path)?;
        let all: Vec<Migration> = crate::migrations::CRATE.iter().chain(app_migrations.iter()).copied().collect();
        migrate(&mut conn, &all, existed, app, backup_dir)?;
        seed_meta(&conn)?;
        Ok(Db { conn: Arc::new(Mutex::new(conn)), path: path.to_path_buf() })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Run `f` in one `BEGIN IMMEDIATE` transaction on a blocking thread. `f` returning an error
    /// rolls everything back.
    pub async fn write<T, E, F>(&self, f: F) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<DbError> + Send + 'static,
        F: FnOnce(&Transaction<'_>) -> Result<T, E> + Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            let tx = guard
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| E::from(DbError::from(e)))?;
            let out = f(&tx)?;
            tx.commit().map_err(|e| E::from(DbError::from(e)))?;
            Ok(out)
        })
        .await
        .map_err(|e| E::from(DbError::Other(format!("blocking task: {e}"))))?
    }

    /// Run `f` with the connection for reading (a deferred transaction, so one consistent snapshot).
    pub async fn read<T, E, F>(&self, f: F) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<DbError> + Send + 'static,
        F: FnOnce(&Transaction<'_>) -> Result<T, E> + Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            let tx = guard
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(|e| E::from(DbError::from(e)))?;
            let out = f(&tx)?;
            drop(tx); // read-only: roll back
            Ok(out)
        })
        .await
        .map_err(|e| E::from(DbError::Other(format!("blocking task: {e}"))))?
    }

    /// Synchronous access for the CLI and tests.
    pub fn with_conn<T>(&self, f: impl FnOnce(&mut Connection) -> T) -> T {
        let mut guard = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut guard)
    }

    /// `VACUUM INTO` a fresh copy at `dest` (which must not exist).
    pub fn copy_to(&self, dest: &Path) -> Result<(), DbError> {
        self.with_conn(|c| vacuum_into(c, dest))
    }
}

fn vacuum_into(conn: &Connection, dest: &Path) -> Result<(), DbError> {
    let tmp = dest.with_extension(format!("tmp-{}", hex::encode(rand::random::<[u8; 4]>())));
    conn.execute("VACUUM INTO ?1", params![tmp.to_string_lossy()])?;
    std::fs::rename(&tmp, dest)?;
    if let Some(dir) = dest.parent() {
        crate::data::fsync_dir(dir)?;
    }
    Ok(())
}

/// Test seam: fail right after applying this migration, before it is recorded.
#[cfg(feature = "testkit")]
pub static FAIL_AFTER_APPLY: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn migrate(
    conn: &mut Connection,
    all: &[Migration],
    existed: bool,
    app: &str,
    backup_dir: Option<&Path>,
) -> Result<(), DbError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (id TEXT PRIMARY KEY, applied_utc TEXT NOT NULL);",
    )?;
    let applied: Vec<String> = {
        let mut st = conn.prepare("SELECT id FROM schema_migrations")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    let known: std::collections::HashSet<&str> = all.iter().map(|m| m.id).collect();
    if let Some(unknown) = applied.iter().find(|id| !known.contains(id.as_str())) {
        return Err(DbError::NewerDatabase(unknown.clone()));
    }
    let pending: Vec<&Migration> = all.iter().filter(|m| !applied.iter().any(|a| a == m.id)).collect();
    if pending.is_empty() {
        return Ok(());
    }
    if existed && !applied.is_empty() {
        if let Some(dir) = backup_dir {
            let dest = dir.join(format!("{app}-pre-{}.db", pending[0].id));
            if !dest.exists() {
                vacuum_into(conn, &dest)?;
            }
        }
    }
    for m in pending {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // A crash between applying and recording can't happen: both are in this transaction.
        tx.execute_batch(m.sql).map_err(|source| DbError::Migration { id: m.id.to_string(), source })?;
        #[cfg(feature = "testkit")]
        if FAIL_AFTER_APPLY.lock().unwrap().as_deref() == Some(m.id) {
            // As if the process died here: the transaction never commits.
            return Err(DbError::Other(format!("injected crash after applying {}", m.id)));
        }
        tx.execute(
            "INSERT INTO schema_migrations (id, applied_utc) VALUES (?1, ?2)",
            params![m.id, crate::clock::fmt_utc(time::OffsetDateTime::now_utc())],
        )?;
        tx.commit()?;
    }
    let fk_violation: Option<String> = conn
        .query_row("PRAGMA foreign_key_check", [], |r| r.get::<_, String>(0))
        .optional()?;
    if let Some(table) = fk_violation {
        return Err(DbError::Other(format!("foreign key check failed after migration (table {table})")));
    }
    Ok(())
}

fn seed_meta(conn: &Connection) -> Result<(), DbError> {
    let epoch = hex::encode(rand::random::<[u8; 16]>());
    for (k, v) in [("change_seq", "0".to_string()), ("sync_epoch", epoch), ("removals_pruned_seq", "0".to_string())] {
        conn.execute(
            "INSERT INTO server_meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO NOTHING",
            params![k, v],
        )?;
    }
    Ok(())
}

/// Take a fresh change number inside the caller's write transaction (BACKEND §7).
pub fn next_change_seq(tx: &Transaction<'_>) -> rusqlite::Result<i64> {
    tx.query_row(
        "UPDATE server_meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'change_seq' RETURNING CAST(value AS INTEGER)",
        [],
        |r| r.get(0),
    )
}

pub fn current_change_seq(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("SELECT CAST(value AS INTEGER) FROM server_meta WHERE key = 'change_seq'", [], |r| r.get(0))
}

pub fn meta_get(conn: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row("SELECT value FROM server_meta WHERE key = ?1", [key], |r| r.get(0)).optional()
}

pub fn meta_set(conn: &Connection, key: &str, value: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO server_meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

/// Replace `sync_epoch`, so every sync cursor made before answers `410` (BACKEND §7).
pub fn rotate_sync_epoch(conn: &Connection) -> rusqlite::Result<()> {
    meta_set(conn, "sync_epoch", &hex::encode(rand::random::<[u8; 16]>()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP_V1: &[Migration] = &[Migration { id: "app_0001", sql: "CREATE TABLE notes (id TEXT PRIMARY KEY);" }];
    const APP_V2: &[Migration] = &[
        Migration { id: "app_0001", sql: "CREATE TABLE notes (id TEXT PRIMARY KEY);" },
        Migration { id: "app_0002", sql: "ALTER TABLE notes ADD COLUMN body TEXT;" },
    ];

    #[test]
    fn refuses_newer_database_and_copies_before_migrating() {
        let dir = crate::data::tests::tempdir();
        let path = dir.join("t.db");
        Db::open(&path, "t", APP_V2, Some(&dir)).unwrap();
        let err = Db::open(&path, "t", APP_V1, Some(&dir)).unwrap_err();
        assert!(matches!(err, DbError::NewerDatabase(id) if id == "app_0002"));

        let path2 = dir.join("u.db");
        drop(Db::open(&path2, "u", APP_V1, Some(&dir)).unwrap());
        Db::open(&path2, "u", APP_V2, Some(&dir)).unwrap();
        assert!(dir.join("u-pre-app_0002.db").exists());
    }

    #[test]
    fn failed_migration_leaves_nothing_recorded_and_rerun_succeeds() {
        let dir = crate::data::tests::tempdir();
        let path = dir.join("t.db");
        Db::open(&path, "t", APP_V1, None).unwrap();
        let bad: &[Migration] = &[
            APP_V1[0],
            Migration { id: "app_0002", sql: "ALTER TABLE notes ADD COLUMN body TEXT; SELECT * FROM nonexistent;" },
        ];
        assert!(Db::open(&path, "t", bad, None).is_err());
        // Nothing half-applied: the good version of 0002 applies cleanly.
        Db::open(&path, "t", APP_V2, None).unwrap();
    }

    #[tokio::test]
    async fn change_seq_is_monotonic() {
        let dir = crate::data::tests::tempdir();
        let db = Db::open(&dir.join("t.db"), "t", &[], None).unwrap();
        let a: i64 = db.write(|tx| next_change_seq(tx).map_err(DbError::from)).await.unwrap();
        let b: i64 = db.write(|tx| next_change_seq(tx).map_err(DbError::from)).await.unwrap();
        assert_eq!(b, a + 1);
    }
}
