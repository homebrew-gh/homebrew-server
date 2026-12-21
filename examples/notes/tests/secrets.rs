//! BACKEND §16 rule 12: stored secrets are encrypted, bound to their row, fail closed (never down),
//! survive a crash during rotation, and never leave in an export. Ported from TimeStamp's
//! `inv_p2_secrets_test.go`.
#![allow(non_snake_case)]

mod common;
use common::*;

const SECRET_A: &str = "sk-live-AAAA-very-secret-value-0001";
const SECRET_B: &str = "https://hooks.example/T000/B000/very-secret-webhook-path";

async fn add_credential(ts: &TestServer, admin: &Person, kind: &str, secret: &str) -> String {
    let r = ts.post("/api/v1/admin/credentials", b(admin), &json!({"kind": kind, "label": kind, "secret": secret})).await;
    assert_eq!(r.code(), 201, "{}", String::from_utf8_lossy(&r.body));
    assert!(!String::from_utf8_lossy(&r.body).contains(secret), "the credential answer echoes the secret");
    id(&r.json)
}

async fn needs_reentry(ts: &TestServer, admin: &Person) -> std::collections::BTreeMap<String, bool> {
    let r = ts.get("/api/v1/admin/credentials", b(admin)).await;
    assert_eq!(r.code(), 200);
    r.json["credentials"].as_array().unwrap().iter().map(|c| (id(c), c["needs_reentry"].as_bool().unwrap())).collect()
}

/// Every byte the database keeps on disk, WAL included.
fn disk_bytes(ts: &TestServer) -> Vec<u8> {
    let db = ts.state.data.as_ref().unwrap().db_path();
    let mut out = vec![];
    for suffix in ["", "-wal", "-shm"] {
        if let Ok(b) = std::fs::read(format!("{}{suffix}", db.display())) {
            out.extend(b);
        }
    }
    out
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

fn key_files(ts: &TestServer) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(ts.dir.path().join("secrets")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).filter(|n| n.starts_with("server.key")).collect();
    v.sort();
    v
}

#[tokio::test]
async fn ts_TestInvP2SecCredentialsEncryptedAndBoundToRow() {
    let w = world();
    let ts = &w.ts;
    let a = add_credential(ts, &w.admin, "transcription", SECRET_A).await;
    let r = ts.post("/api/v1/me/notifications/channels", b(&w.owner), &json!({"kind": "webhook", "label": "hook", "config": {"url": SECRET_B}})).await;
    assert_eq!(r.code(), 201, "{}", String::from_utf8_lossy(&r.body));
    assert!(!String::from_utf8_lossy(&r.body).contains("very-secret-webhook"), "the channel answer echoes its config");
    let l = ts.get("/api/v1/me/notifications/channels", b(&w.owner)).await;
    assert!(!String::from_utf8_lossy(&l.body).contains("very-secret-webhook"), "the channel list shows its config");
    ts.sql(|c| c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap());
    let disk = disk_bytes(ts);
    assert!(!contains(&disk, SECRET_A) && !contains(&disk, "very-secret-webhook"), "a secret is on disk in plain text");
    assert_eq!(homebrew_server::secrets::server_credential(&ts.state, "transcription").await.as_deref(), Some(SECRET_A));
    assert_eq!(needs_reentry(ts, &w.admin).await.get(&a), Some(&false));
    // A blob moved to another row, or a row whose kind changed, doesn't open.
    let b2 = add_credential(ts, &w.admin, "other", "second secret value").await;
    ts.sql(|c| c.execute("UPDATE credentials SET secret_encrypted = (SELECT secret_encrypted FROM credentials WHERE id = ?1) WHERE id = ?2", [&a, &b2]).unwrap());
    assert_eq!(needs_reentry(ts, &w.admin).await.get(&b2), Some(&true), "a blob copied to another row still opens");
    // Even a row that differs only in its id: move A's blob and kind onto a fresh row.
    let b3 = add_credential(ts, &w.admin, "third", "third secret value").await;
    ts.sql(|c| {
        let blob: Vec<u8> = c.query_row("SELECT secret_encrypted FROM credentials WHERE id = ?1", [&a], |r| r.get(0)).unwrap();
        c.execute("UPDATE credentials SET kind = 'parked' WHERE id = ?1", [&a]).unwrap();
        c.execute("UPDATE credentials SET kind = 'transcription', secret_encrypted = ?2 WHERE id = ?1", rusqlite::params![&b3, blob]).unwrap();
    });
    assert_eq!(needs_reentry(ts, &w.admin).await.get(&b3), Some(&true), "a blob opens in another row of the same kind");
    assert_eq!(homebrew_server::secrets::server_credential(&ts.state, "transcription").await, None, "a moved blob was used");
    ts.sql(|c| {
        c.execute("DELETE FROM credentials WHERE id = ?1", [&b3]).unwrap();
        c.execute("UPDATE credentials SET kind = 'transcription' WHERE id = ?1", [&a]).unwrap();
    });
    assert_eq!(needs_reentry(ts, &w.admin).await.get(&a), Some(&false), "moving the row back should open again");
    ts.sql(|c| c.execute("UPDATE credentials SET kind = 'renamed' WHERE id = ?1", [&a]).unwrap());
    assert_eq!(needs_reentry(ts, &w.admin).await.get(&a), Some(&true), "a blob opens after its row's kind changed");
    assert_eq!(homebrew_server::secrets::server_credential(&ts.state, "renamed").await, None);
    // A channel whose owner changed doesn't open either: it is reported, not used.
    let ch = id(&r.json);
    ts.sql(|c| c.execute("UPDATE notification_channels SET user_id = ?2 WHERE id = ?1", [&ch, &w.member.id]).unwrap());
    let l = ts.get("/api/v1/me/notifications/channels", b(&w.member)).await;
    assert_eq!(l.json["channels"][0]["needs_reentry"], true, "{}", l.json);
    // Re-entering fixes it.
    let r = ts.send("PUT", &format!("/api/v1/admin/credentials/{b2}"), b(&w.admin), Some(&json!({"secret": "fresh"}))).await;
    assert_eq!((r.code(), r.json["needs_reentry"].clone()), (200, json!(false)));
    // The server key file is private.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(ts.dir.path().join("secrets/server.key")).unwrap().permissions().mode();
        assert_eq!(m & 0o077, 0, "server.key is readable by others: {m:o}");
    }
}

#[tokio::test]
async fn ts_TestInvP2SecMissingServerKeyFailsClosedNotDown() {
    let w = world();
    let (admin, owner) = (w.admin.clone(), w.owner.clone());
    let ts = w.ts;
    let n = note(&ts, &owner, "home", "survives key loss", "household").await;
    let a = add_credential(&ts, &admin, "transcription", SECRET_A).await;
    let blob0: Vec<u8> = ts.sql(|c| c.query_row("SELECT secret_encrypted FROM credentials WHERE id = ?1", [&a], |r| r.get(0)).unwrap());
    // Control: a restart with the right key changes nothing.
    let ts = ts.restart(notes::app()).unwrap();
    assert_eq!(needs_reentry(&ts, &admin).await.get(&a), Some(&false));
    // The key is lost: a new one is made, the old row needs re-entry, and the server still serves.
    std::fs::remove_file(ts.dir.path().join("secrets/server.key")).unwrap();
    let ts = ts.restart(notes::app()).expect("a lost server.key took the server down");
    assert_eq!(needs_reentry(&ts, &admin).await.get(&a), Some(&true));
    let blob1: Vec<u8> = ts.sql(|c| c.query_row("SELECT secret_encrypted FROM credentials WHERE id = ?1", [&a], |r| r.get(0)).unwrap());
    assert_eq!(blob0, blob1, "startup rewrote or dropped the blob it couldn't open");
    assert_eq!(ts.get(&format!("/api/v1/households/home/notes/{}", id(&n)), b(&owner)).await.code(), 200);
    assert_eq!(homebrew_server::secrets::server_credential(&ts.state, "transcription").await, None, "a needs-re-entry secret was used");
    let new_key = std::fs::read(ts.dir.path().join("secrets/server.key")).unwrap();
    // A corrupt key file: up, closed, and the file left as it was for the admin to fix.
    std::fs::write(ts.dir.path().join("secrets/server.key"), b"short").unwrap();
    let ts = ts.restart(notes::app()).expect("a corrupt server.key took the server down");
    assert_eq!(std::fs::read(ts.dir.path().join("secrets/server.key")).unwrap(), b"short", "startup replaced a corrupt key");
    assert_eq!(ts.get(&format!("/api/v1/households/home/notes/{}", id(&n)), b(&owner)).await.code(), 200);
    let r = ts.post("/api/v1/admin/credentials", b(&admin), &json!({"kind": "x", "label": "x", "secret": "y"})).await;
    assert!(r.code() >= 500, "a secret was sealed without a key: {}", r.code());
    assert!(needs_reentry(&ts, &admin).await.values().all(|v| *v));
    // Putting the key back restores the re-entered state.
    std::fs::write(ts.dir.path().join("secrets/server.key"), &new_key).unwrap();
    let ts = ts.restart(notes::app()).unwrap();
    assert_eq!(needs_reentry(&ts, &admin).await.get(&a), Some(&true));
}

async fn rotate(ts: TestServer) -> TestServer {
    let (cfg, clock, dir) = ts.stop();
    homebrew_server::cli::run(notes::app, vec![], ["secrets", "rotate-key", "--data", dir.path().to_str().unwrap()].map(String::from)).await.expect("rotate-key");
    TestServer::start(notes::app(), cfg, dir, clock).map_err(|e| e.0).unwrap()
}

#[tokio::test]
async fn ts_TestInvP2SecCLIRotateKey() {
    let w = world();
    let (admin, owner) = (w.admin.clone(), w.owner.clone());
    let ts = w.ts;
    let a = add_credential(&ts, &admin, "transcription", SECRET_A).await;
    let r = ts.post("/api/v1/me/notifications/channels", b(&owner), &json!({"kind": "webhook", "label": "hook", "config": {"url": SECRET_B}})).await;
    assert_eq!(r.code(), 201);
    // A row already unreadable stays as it is.
    let lost = add_credential(&ts, &admin, "lost", "lost secret").await;
    ts.sql(|c| c.execute("UPDATE credentials SET kind = 'lost2' WHERE id = ?1", [&lost]).unwrap());
    let key0 = std::fs::read(ts.dir.path().join("secrets/server.key")).unwrap();
    // Rotation refuses to run while the server holds the data folder.
    let r = homebrew_server::cli::run(notes::app, vec![], ["secrets", "rotate-key", "--data", ts.dir.path().to_str().unwrap()].map(String::from)).await;
    assert!(r.is_err(), "rotate-key ran beside a live server");
    let ts = rotate(ts).await;
    let key1 = std::fs::read(ts.dir.path().join("secrets/server.key")).unwrap();
    assert_ne!(key0, key1, "rotate-key kept the key");
    // The old key stays only because the unreadable row still names it.
    assert_eq!(key_files(&ts), vec!["server.key".to_string(), "server.key.prev".to_string()]);
    assert_eq!(homebrew_server::secrets::server_credential(&ts.state, "transcription").await.as_deref(), Some(SECRET_A));
    let m = needs_reentry(&ts, &admin).await;
    assert_eq!(m.get(&a), Some(&false));
    assert_eq!(m.get(&lost), Some(&true));
    let l = ts.get("/api/v1/me/notifications/channels", b(&owner)).await;
    assert_eq!(l.json["channels"][0]["needs_reentry"], false);
    // Once that row is gone, the next start drops the old key.
    assert_eq!(ts.delete(&format!("/api/v1/admin/credentials/{lost}"), b(&admin)).await.code(), 204);
    let ts = ts.restart(notes::app()).unwrap();
    assert_eq!(key_files(&ts), vec!["server.key".to_string()], "an unused old key was left behind");
    // Twice in a row is fine.
    let ts = rotate(ts).await;
    let ts = rotate(ts).await;
    assert_eq!(key_files(&ts), vec!["server.key".to_string()]);
    assert_eq!(homebrew_server::secrets::server_credential(&ts.state, "transcription").await.as_deref(), Some(SECRET_A));
}

#[tokio::test]
async fn ts_TestInvP2SecRotationCrashRecovery() {
    let w = world();
    let admin = w.admin.clone();
    let ts = w.ts;
    let a = add_credential(&ts, &admin, "transcription", SECRET_A).await;
    let sd = |ts: &TestServer| ts.dir.path().join("secrets");
    let mut checked = 0;
    // (1) A crash before the re-encryption committed: a stray .next, rows under the current key.
    let (cfg, clock, dir) = ts.stop();
    std::fs::write(dir.path().join("secrets/server.key.next"), [7u8; 32]).unwrap();
    let ts = TestServer::start(notes::app(), cfg, dir, clock).map_err(|e| e.0).unwrap();
    assert_eq!(key_files(&ts), vec!["server.key".to_string()], "a stray .next survived startup");
    assert_eq!(homebrew_server::secrets::server_credential(&ts.state, "transcription").await.as_deref(), Some(SECRET_A));
    checked += 1;
    // Rotate for real, then rebuild each later crash point from the result: the rows are under
    // the new key, and the key files are as a crash at that point leaves them.
    let old_key = std::fs::read(sd(&ts).join("server.key")).unwrap();
    let mut ts = rotate(ts).await;
    let new_key = std::fs::read(sd(&ts).join("server.key")).unwrap();
    for point in ["committed, before the renames", "between the renames", "after the renames"] {
        let (cfg, clock, dir) = ts.stop();
        let s = dir.path().join("secrets");
        let _ = std::fs::remove_file(s.join("server.key"));
        match point {
            "committed, before the renames" => {
                std::fs::write(s.join("server.key"), &old_key).unwrap();
                std::fs::write(s.join("server.key.next"), &new_key).unwrap();
            }
            "between the renames" => {
                std::fs::write(s.join("server.key.prev"), &old_key).unwrap();
                std::fs::write(s.join("server.key.next"), &new_key).unwrap();
            }
            _ => {
                std::fs::write(s.join("server.key"), &new_key).unwrap();
                std::fs::write(s.join("server.key.prev"), &old_key).unwrap();
            }
        }
        ts = TestServer::start(notes::app(), cfg, dir, clock).map_err(|e| e.0).unwrap();
        assert_eq!(key_files(&ts), vec!["server.key".to_string()], "{point}: key files left after recovery");
        assert_eq!(std::fs::read(sd(&ts).join("server.key")).unwrap(), new_key, "{point}: recovery picked the wrong key");
        assert_eq!(homebrew_server::secrets::server_credential(&ts.state, "transcription").await.as_deref(), Some(SECRET_A), "{point}: the secret was lost");
        assert_eq!(needs_reentry(&ts, &admin).await.get(&a), Some(&false));
        checked += 1;
    }
    // A key a row still uses is never deleted: rows under .prev (a crash with .prev the only key
    // they open under) keep it.
    let (cfg, clock, dir) = ts.stop();
    let s = dir.path().join("secrets");
    std::fs::write(s.join("server.key.prev"), &new_key).unwrap();
    std::fs::write(s.join("server.key"), [9u8; 32]).unwrap();
    let ts = TestServer::start(notes::app(), cfg, dir, clock).map_err(|e| e.0).unwrap();
    assert!(key_files(&ts).contains(&"server.key.prev".to_string()), "startup deleted the only key the rows open under");
    checked += 1;
    assert_eq!(checked, 5);
}

#[tokio::test]
async fn ts_TestInvP2SecExportNeverCarriesSecrets() {
    let w = world();
    let ts = &w.ts;
    add_credential(ts, &w.admin, "transcription", SECRET_A).await;
    let r = ts.post("/api/v1/me/notifications/channels", b(&w.owner), &json!({"kind": "webhook", "label": "hook", "config": {"url": SECRET_B}})).await;
    assert_eq!(r.code(), 201);
    let (_, tok) = ts.mint(&w.owner, "api", &["read"], &["*"], &["household"]);
    note(ts, &w.owner, "home", "exported note", "private").await;
    let out = homebrew_server::testkit::TempDir::new("export");
    let dest = out.path().join("x");
    homebrew_server::backup::export(&ts.state, "olive", &dest).await.unwrap();
    let mut all = vec![];
    for e in walk(&dest) {
        all.extend(std::fs::read(e).unwrap());
    }
    assert!(contains(&all, "exported note"), "the export is missing the owner's note");
    let pw_hash: String = ts.sql(|c| c.query_row("SELECT password_hash FROM users WHERE username = 'olive'", [], |r| r.get(0)).unwrap());
    let key = std::fs::read(ts.dir.path().join("secrets/server.key")).unwrap();
    for (what, needle) in [
        ("an admin credential", SECRET_A.to_string()),
        ("a channel's config", "very-secret-webhook".to_string()),
        ("a token", tok.clone()),
        ("a token hash", homebrew_server::util::secret_hash(&tok)),
        ("a session", w.owner.session.clone()),
        ("the password hash", pw_hash),
        ("the encrypted columns", "secret_encrypted".into()),
        ("the encrypted columns", "config_encrypted".into()),
    ] {
        assert!(!contains(&all, &needle), "the export carries {what}");
    }
    assert!(!all.windows(32).any(|w| w == key.as_slice()), "the export carries the server key");
}

fn walk(p: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    for e in std::fs::read_dir(p).unwrap() {
        let e = e.unwrap().path();
        if e.is_dir() {
            out.extend(walk(&e));
        } else {
            out.push(e);
        }
    }
    out
}

/// A person's own stored secret (B §9): sealed to its row, owner, household and kind; opened only
/// for them; invisible to admins; and covered by key rotation.
#[tokio::test]
async fn TestInvPersonalSecretBelongsToOnePerson() {
    use homebrew_server::error::ApiError;
    use homebrew_server::secrets::{open_user_credential, store_user_credential};
    const URL: &str = "https://user:very-secret-access@bank.example/simple";
    async fn open(ts: &TestServer, cid: &str, user: &str, house: &str, kind: &str) -> Option<String> {
        let (st, a) = (ts.state.clone(), [cid.to_string(), user.to_string(), house.to_string(), kind.to_string()]);
        ts.state.db.write(move |tx| -> Result<_, ApiError> { Ok(open_user_credential(tx, &st, &a[0], &a[1], &a[2], &a[3])?.map(|s| s.to_string())) }).await.unwrap()
    }
    async fn store(ts: &TestServer, user: &str, house: &str, kind: &str, label: &str, secret: &str) -> Result<String, ApiError> {
        let (st, a) = (ts.state.clone(), [user.to_string(), house.to_string(), kind.to_string(), label.to_string(), secret.to_string()]);
        ts.state.db.write(move |tx| store_user_credential(tx, &st, &a[0], &a[1], &a[2], &a[3], &a[4])).await
    }
    let w = world();
    let ts = &w.ts;
    let cid = store(ts, &w.owner.id, &w.home, "bank_access", "My bank", URL).await.unwrap();
    assert_eq!(open(ts, &cid, &w.owner.id, &w.home, "bank_access").await.as_deref(), Some(URL));
    assert!(ts.count("SELECT count(*) FROM credentials WHERE last_used_utc IS NOT NULL") == 1, "use isn't recorded");
    for (what, u, h, k) in [("another person", &w.member.id, &w.home, "bank_access"), ("another household", &w.owner.id, &w.away, "bank_access"), ("another kind", &w.owner.id, &w.home, "other")] {
        assert_eq!(open(ts, &cid, u, h, k).await, None, "{what} opened it");
    }
    ts.sql(|c| c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap());
    assert!(!contains(&disk_bytes(ts), "very-secret-access"), "the secret is on disk in plain text");
    // An admin can't list, replace or delete it, and learns nothing by trying.
    let l = ts.get("/api/v1/admin/credentials", b(&w.admin)).await;
    assert_eq!(l.json["credentials"], json!([]));
    let ghost = homebrew_server::util::new_id();
    for target in [&cid, &ghost] {
        let p = format!("/api/v1/admin/credentials/{target}");
        assert_eq!(ts.send("PUT", &p, b(&w.admin), Some(&json!({"secret": "x"}))).await.code(), 404);
        assert_eq!(ts.delete(&p, b(&w.admin)).await.code(), 404);
    }
    assert_eq!(homebrew_server::secrets::server_credential(&ts.state, "bank_access").await, None, "a personal secret answered as the server's");
    // A row handed to someone else in the database doesn't open.
    ts.sql(|c| c.execute("UPDATE credentials SET owner_user_id = ?2 WHERE id = ?1", [&cid, &w.member.id]).unwrap());
    assert_eq!(open(ts, &cid, &w.member.id, &w.home, "bank_access").await, None);
    ts.sql(|c| c.execute("UPDATE credentials SET owner_user_id = ?2 WHERE id = ?1", [&cid, &w.owner.id]).unwrap());
    // Someone who left the household can't have it used there.
    ts.sql(|c| c.execute("DELETE FROM household_members WHERE user_id = ?1", [&w.owner.id]).unwrap());
    assert_eq!(open(ts, &cid, &w.owner.id, &w.home, "bank_access").await, None, "a former member's secret still opens");
    ts.join(&w.home, &w.owner, "owner");
    // Bad input and non-members are refused, and nothing is stored.
    for (u, h, k, l, s) in [
        (&w.stranger.id, &w.home, "bank_access", "l", "s"), (&w.owner.id, &w.home, "Bad Kind", "l", "s"),
        (&w.owner.id, &w.home, "bank_access", " ", "s"), (&w.owner.id, &w.home, "bank_access", "l", ""),
    ] {
        assert!(store(ts, u, h, k, l, s).await.is_err(), "{k} {l:?} {s:?}");
    }
    assert_eq!(ts.count("SELECT count(*) FROM credentials"), 1);
    // Rotation re-seals it.
    let (o, h) = (w.owner.id.clone(), w.home.clone());
    let ts = rotate(w.ts).await;
    assert_eq!(open(&ts, &cid, &o, &h, "bank_access").await.as_deref(), Some(URL));
}
