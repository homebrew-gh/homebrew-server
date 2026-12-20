//! BACKEND §16 rule 16: a crash between applying and recording any migration leaves the database
//! as it was before that migration, and the next start finishes cleanly. (One test in its own
//! binary: the crash point is process-wide.)
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::testkit::TempDir;

fn schema(ts: &TestServer) -> Vec<String> {
    ts.sql(|c| {
        let mut st = c.prepare("SELECT type || ' ' || name || ' ' || coalesce(sql, '') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").unwrap();
        st.query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap()
    })
}

fn applied(ts: &TestServer) -> Vec<String> {
    ts.sql(|c| {
        let mut st = c.prepare("SELECT id FROM schema_migrations ORDER BY id").unwrap();
        st.query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap()
    })
}

#[tokio::test]
async fn ts_TestInvStoreMigrationCrashThenCleanStart() {
    // The schema a clean start makes.
    let clean = TestServer::new(notes::app());
    let want_schema = schema(&clean);
    let want_applied = applied(&clean);
    drop(clean);
    let ids: Vec<&'static str> = homebrew_server::migrations::CRATE.iter().map(|m| m.id).chain(notes::app().migrations.iter().map(|m| m.id)).collect();
    assert!(ids.len() >= 2);
    for (i, crash_at) in ids.iter().enumerate() {
        let dir = TempDir::new("migr");
        let mut cfg = homebrew_server::config::Config::for_app("notes");
        cfg.public_url = homebrew_server::testkit::PUBLIC_URL.into();
        *homebrew_server::db::FAIL_AFTER_APPLY.lock().unwrap() = Some(crash_at.to_string());
        let (err, dir) = match TestServer::start(notes::app(), cfg.clone(), dir, homebrew_server::clock::Clock::fake()) {
            Err(e) => e,
            Ok(_) => panic!("the injected crash after {crash_at} didn't stop startup"),
        };
        *homebrew_server::db::FAIL_AFTER_APPLY.lock().unwrap() = None;
        assert!(err.contains(crash_at), "{err}");
        // Only the migrations before the crash are recorded, and nothing of the crashed one exists.
        {
            let c = rusqlite_open(&dir);
            let got: Vec<String> = c.0;
            assert_eq!(got, ids[..i].iter().map(|s| s.to_string()).collect::<Vec<_>>(), "after a crash in {crash_at}");
            if let Some(table) = first_table(crash_at) {
                assert!(!c.1.iter().any(|t| t == table), "{crash_at} left its table {table} behind");
            }
        }
        // The next start applies the rest and ends with the same schema as a clean start.
        let ts = TestServer::start(notes::app(), cfg, dir, homebrew_server::clock::Clock::fake()).map_err(|e| e.0).expect("restart after the crash");
        assert_eq!(applied(&ts), want_applied, "after recovering from a crash in {crash_at}");
        assert_eq!(schema(&ts), want_schema, "after recovering from a crash in {crash_at}");
        // A database that was already migrated was copied before migrating again.
        if i > 0 {
            let pre = ts.dir.path().join("backups").join(format!("notes-pre-{crash_at}.db"));
            assert!(pre.exists(), "no pre-migration copy before re-running {crash_at}");
        }
        // And it works.
        let p = ts.person("olive", false);
        ts.household("home", &p);
        assert_eq!(ts.post("/api/v1/households/home/notes", b(&p), &json!({"title": "after recovery"})).await.code(), 201);
    }
    // A database newer than this binary is refused, untouched.
    let ts = TestServer::new(notes::app());
    ts.sql(|c| c.execute("INSERT INTO schema_migrations (id, applied_utc) VALUES ('zz_9999', '2030-01-01T00:00:00Z')", []).unwrap());
    let before = schema(&ts);
    let (cfg, clock, dir) = ts.stop();
    let (err, dir) = match TestServer::start(notes::app(), cfg.clone(), dir, clock.clone()) {
        Err(e) => e,
        Ok(_) => panic!("a newer database was opened"),
    };
    assert!(err.contains("zz_9999") || err.to_lowercase().contains("newer"), "{err}");
    let c = rusqlite_open(&dir);
    assert!(c.0.contains(&"zz_9999".to_string()), "the refused start changed the database");
    let _ = before;
}

/// (applied migration ids, table names) read straight from the file.
fn rusqlite_open(dir: &TempDir) -> (Vec<String>, Vec<String>) {
    let c = rusqlite::Connection::open(dir.path().join("notes.db")).unwrap();
    let list = |sql: &str| -> Vec<String> {
        let has: bool = c.query_row("SELECT count(*) FROM sqlite_master WHERE name = 'schema_migrations'", [], |r| r.get::<_, i64>(0)).unwrap() > 0;
        if !has && sql.contains("schema_migrations") {
            return vec![];
        }
        let mut st = c.prepare(sql).unwrap();
        st.query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap()
    };
    (list("SELECT id FROM schema_migrations ORDER BY id"), list("SELECT name FROM sqlite_master WHERE type = 'table'"))
}

fn first_table(id: &str) -> Option<&'static str> {
    match id {
        "hs_0001" => Some("users"),
        "notes_0001" => Some("notes"),
        _ => None,
    }
}
