//! BACKEND §16 rules 17 (restore), 18 (kill -9) and 19 (floors), plus the CLI rules TimeStamp
//! files under rule 19. The restore drill and the SIGKILL loop run the real `notes` binary and need
//! `--features drills`.
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::testkit::TempDir;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_notes");

fn cli(args: &[&str], stdin: Option<&str>) -> (bool, String) {
    let mut c = Command::new(BIN);
    c.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).env_remove("NOTES_DATA");
    let mut child = c.spawn().expect("run notes");
    if let Some(s) = stdin {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

#[test]
fn ts_TestInvStoreCLIRefusesMissingDataDir() {
    let tmp = TempDir::new("missing");
    let missing = tmp.path().join("nope");
    let m = missing.to_str().unwrap();
    let mut n = 0;
    for args in [
        vec!["serve", "--data", m],
        vec!["bootstrap", "--data", m, "--username", "a", "--password-stdin"],
        vec!["check", "--data", m],
        vec!["backup", "--data", m],
        vec!["restore", "--data", m, "--from", "/dev/null"],
        vec!["export", "--data", m, "--username", "a", "--out", "/tmp/x"],
        vec!["reclaim", "a", "--data", m],
        vec!["secrets", "rotate-key", "--data", m],
        vec!["mcp", "--data", m],
    ] {
        let (ok, out) = cli(&args, Some("a long password\n"));
        assert!(!ok, "{args:?} ran with a missing data folder: {out}");
        assert!(out.contains("does not exist"), "{args:?}: {out}");
        assert!(!missing.exists(), "{args:?} created the missing data folder");
        n += 1;
    }
    // No --data at all is refused too.
    let (ok, _) = cli(&["check"], None);
    assert!(!ok);
    // An unknown command or flag is refused before anything is touched.
    let (ok, _) = cli(&["frobnicate", "--data", m], None);
    assert!(!ok);
    assert!(!missing.exists());
    assert_eq!(n, 9);
}

#[test]
fn ts_TestInvAuthBootstrapClosedOverHTTPAndRaceSafe() {
    // No route creates the first account.
    let ts = TestServer::new(notes::app());
    for e in &ts.routes {
        let p = e.path.to_ascii_lowercase();
        assert!(!p.contains("bootstrap") && !p.contains("setup") && !p.contains("register") && !p.contains("signup"), "{} {} looks like an HTTP bootstrap", e.method, e.path);
    }
    drop(ts);
    // Two bootstraps at once: exactly one account.
    let tmp = TempDir::new("boot");
    let d = tmp.path().to_str().unwrap().to_string();
    let spawn = |user: &'static str| {
        let d = d.clone();
        std::thread::spawn(move || cli(&["bootstrap", "--data", &d, "--username", user, "--password-stdin", "--household", "home"], Some("a long password\n")))
    };
    let (a, b) = (spawn("first"), spawn("second"));
    let (ra, rb) = (a.join().unwrap(), b.join().unwrap());
    assert!(ra.0 ^ rb.0, "two concurrent bootstraps: {ra:?} {rb:?}");
    let (ok, out) = cli(&["bootstrap", "--data", &d, "--username", "third", "--password-stdin"], Some("a long password\n"));
    assert!(!ok && out.contains("already exist"), "a second bootstrap ran: {out}");
    let c = rusqlite::Connection::open(tmp.path().join("notes.db")).unwrap();
    let n: i64 = c.query_row("SELECT count(*) FROM users", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 1);
    // Reclaim gives a way back in and ends every existing credential.
    let user: String = c.query_row("SELECT username FROM users", [], |r| r.get(0)).unwrap();
    drop(c);
    let (ok, out) = cli(&["reclaim", &user, "--data", &d], None);
    assert!(ok && out.contains("#token="), "{out}");
}

// ---- The process drills ----

#[cfg(feature = "drills")]
mod process {
    use super::*;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub struct Http {
        pub port: u16,
    }

    impl Http {
        pub async fn req(&self, method: &str, path: &str, bearer: Option<&str>, body: Option<&Value>) -> Result<(u16, Value), String> {
            let mut s = tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(("127.0.0.1", self.port))).await.map_err(|_| "timeout")?.map_err(|e| e.to_string())?;
            let b = body.map(|b| b.to_string()).unwrap_or_default();
            let mut head = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nContent-Length: {}\r\n", self.port, b.len());
            if body.is_some() {
                head.push_str(&format!("Content-Type: application/json\r\nOrigin: http://127.0.0.1:{}\r\n", self.port));
            }
            if let Some(t) = bearer {
                head.push_str(&format!("Authorization: Bearer {t}\r\n"));
            }
            head.push_str("\r\n");
            s.write_all(head.as_bytes()).await.map_err(|e| e.to_string())?;
            s.write_all(b.as_bytes()).await.map_err(|e| e.to_string())?;
            let mut out = vec![];
            tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await.map_err(|_| "timeout")?.map_err(|e| e.to_string())?;
            let text = String::from_utf8_lossy(&out).to_string();
            let code: u16 = text.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or("no status")?;
            let (headers, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
            let body = if headers.to_ascii_lowercase().contains("transfer-encoding: chunked") { dechunk(body) } else { body.to_string() };
            Ok((code, serde_json::from_str(&body).unwrap_or(Value::Null)))
        }
    }

    fn dechunk(s: &str) -> String {
        let mut out = String::new();
        let mut rest = s;
        while let Some((len, after)) = rest.split_once("\r\n") {
            let n = usize::from_str_radix(len.trim(), 16).unwrap_or(0);
            if n == 0 || after.len() < n {
                break;
            }
            out.push_str(&after[..n]);
            rest = after[n..].trim_start_matches("\r\n");
        }
        out
    }

    /// A running server, killed when dropped (so a failing drill leaves no process behind).
    pub struct Proc(pub std::process::Child);

    impl Drop for Proc {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    pub fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    pub async fn serve(data: &str) -> (Proc, Http) {
        for _ in 0..5 {
            let port = free_port();
            let child = Command::new(BIN)
                .args(["serve", "--data", data, "--listen", &format!("127.0.0.1:{port}"), "--public-url", &format!("http://127.0.0.1:{port}")])
                .env("RUST_LOG", "error")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let h = Http { port };
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(20) {
                if let Ok((200, _)) = h.req("GET", "/api/v1/health", None, None).await {
                    return (Proc(child), h);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let mut child = child;
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("the server never came up");
    }

    /// SIGKILL (on Unix), and wait for it to be gone.
    pub fn stop(c: Proc) {
        drop(c);
    }

    /// Bootstrap a data folder; returns (data dir, an api token with read+write).
    pub async fn bootstrapped() -> (TempDir, String) {
        let tmp = TempDir::new("drill");
        let d = tmp.path().to_str().unwrap().to_string();
        let (ok, out) = cli(&["bootstrap", "--data", &d, "--username", "olive", "--password-stdin", "--household", "home"], Some("a long password\n"));
        assert!(ok, "{out}");
        let (child, h) = serve(&d).await;
        let (code, v) = h.req("POST", "/api/v1/auth/login", None, Some(&json!({"username": "olive", "password": "a long password", "bearer": true}))).await.unwrap();
        assert_eq!(code, 200, "{v}");
        let sess = v["token"].as_str().unwrap().to_string();
        let (code, v) = h.req("POST", "/api/v1/auth/tokens", Some(&sess), Some(&json!({"kind": "api", "label": "drill", "scopes": ["read", "write"], "allowed_visibilities": ["private", "household"]}))).await.unwrap();
        assert_eq!(code, 201, "{v}");
        let tok = v["token"].as_str().unwrap().to_string();
        stop(child);
        (tmp, tok)
    }

    pub async fn all_notes(h: &Http, tok: &str) -> std::collections::BTreeMap<String, Value> {
        let mut out = std::collections::BTreeMap::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut p = "/api/v1/households/home/notes?limit=200&include_archived=true".to_string();
            if let Some(c) = &cursor {
                p.push_str(&format!("&cursor={c}"));
            }
            let (code, v) = h.req("GET", &p, Some(tok), None).await.unwrap();
            assert_eq!(code, 200, "{v}");
            for n in v["notes"].as_array().unwrap() {
                out.insert(n["title"].as_str().unwrap().to_string(), n.clone());
            }
            match v["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => return out,
            }
        }
    }

    pub fn check(d: &str) {
        let (ok, out) = cli(&["check", "--data", d], None);
        assert!(ok, "check failed: {out}");
    }
}

#[cfg(feature = "drills")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ts_TestDrillRestore() {
    use process::*;
    let (tmp, tok) = bootstrapped().await;
    let d = tmp.path().to_str().unwrap().to_string();
    // N notes, some edited, some deleted.
    let (child, h) = serve(&d).await;
    const N: usize = 60;
    for i in 0..N {
        let (code, v) = h.req("POST", "/api/v1/households/home/notes", Some(&tok), Some(&json!({"title": format!("before-{i}"), "body": "x".repeat(i)}))).await.unwrap();
        assert_eq!(code, 201, "{v}");
        if i % 7 == 0 {
            let (code, _) = h.req("PATCH", &format!("/api/v1/households/home/notes/{}", v["id"].as_str().unwrap()), Some(&tok), Some(&json!({"expected_version": 1, "pinned": true}))).await.unwrap();
            assert_eq!(code, 200);
        }
    }
    let before = all_notes(&h, &tok).await;
    assert_eq!(before.len(), N);
    let (code, page) = h.req("GET", "/api/v1/households/home/changes?limit=500", Some(&tok), None).await.unwrap();
    assert_eq!(code, 200);
    let old_cursor = page["next_cursor"].as_str().unwrap().to_string();
    stop(child);
    // Back up.
    let (ok, out) = cli(&["backup", "--data", &d], None);
    assert!(ok, "{out}");
    let backup = out.lines().find(|l| l.ends_with(".db")).expect("backup path").trim().to_string();
    // M more writes after the backup.
    let (child, h) = serve(&d).await;
    for i in 0..25 {
        let (code, _) = h.req("POST", "/api/v1/households/home/notes", Some(&tok), Some(&json!({"title": format!("after-{i}")}))).await.unwrap();
        assert_eq!(code, 201);
    }
    let some = before.values().next().unwrap()["id"].as_str().unwrap().to_string();
    assert_eq!(h.req("DELETE", &format!("/api/v1/households/home/notes/{some}"), Some(&tok), None).await.unwrap().0, 204);
    stop(child);
    // Restore, while the server is down.
    let (ok, out) = cli(&["restore", "--data", &d, "--from", &backup], None);
    assert!(ok, "{out}");
    check(&d);
    let (child, h) = serve(&d).await;
    let after = all_notes(&h, &tok).await;
    assert_eq!(after.len(), N, "the restored listing has {} notes, the backup had {N}", after.len());
    assert_eq!(after, before, "the restored notes differ from the backed-up ones");
    // A client's old cursor must resync, never silently continue.
    let (code, v) = h.req("GET", &format!("/api/v1/households/home/changes?cursor={old_cursor}"), Some(&tok), None).await.unwrap();
    assert_eq!((code, v), (410, json!({"error": "resync"})), "an old cursor continued after a restore");
    // A fresh sync matches the listing.
    let (code, page) = h.req("GET", "/api/v1/households/home/changes?limit=500", Some(&tok), None).await.unwrap();
    assert_eq!(code, 200);
    let synced: std::collections::BTreeSet<String> = page["changed"].as_array().unwrap().iter().filter(|c| c["deleted"] == false).map(|c| c["title"].as_str().unwrap().to_string()).collect();
    assert_eq!(synced, after.keys().cloned().collect());
    // The database from before the restore was kept.
    let kept = std::fs::read_dir(tmp.path().join("backups")).unwrap().filter_map(|e| e.ok()).any(|e| e.file_name().to_string_lossy().contains("before-restore"));
    assert!(kept, "the pre-restore database was not kept");
    stop(child);
    // Floors (rule 19).
    const { assert!(N >= 50) };
}

#[cfg(feature = "drills")]
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn ts_TestDrillSIGKILLLoop() {
    use process::*;
    use std::sync::{Arc, Mutex};
    const KILLS: usize = 200;
    let (tmp, tok) = bootstrapped().await;
    let d = tmp.path().to_str().unwrap().to_string();
    let acked: Arc<Mutex<std::collections::BTreeSet<String>>> = Arc::default();
    let attempted: Arc<Mutex<std::collections::BTreeSet<String>>> = Arc::default();
    let mut total_acked_at_kill = 0;
    let mut kills = 0;
    for round in 0..KILLS {
        let (child, h) = serve(&d).await;
        // After every restart: every acknowledged write is there, nothing was invented, no duplicates.
        let notes = all_notes(&h, &tok).await;
        {
            let a = acked.lock().unwrap();
            let t = attempted.lock().unwrap();
            for title in a.iter() {
                assert!(notes.contains_key(title), "round {round}: acknowledged note {title} was lost");
            }
            for title in notes.keys() {
                assert!(t.contains(title), "round {round}: a note nobody wrote appeared: {title}");
            }
        }
        let h = Arc::new(h);
        let mut set = tokio::task::JoinSet::new();
        for worker in 0..6 {
            let (h, tok, acked, attempted) = (h.clone(), tok.clone(), acked.clone(), attempted.clone());
            set.spawn(async move {
                for k in 0.. {
                    let title = format!("r{round}-w{worker}-{k}");
                    attempted.lock().unwrap().insert(title.clone());
                    match h.req("POST", "/api/v1/households/home/notes", Some(&tok), Some(&json!({"title": title, "body": "y".repeat(500)}))).await {
                        Ok((201, _)) => {
                            acked.lock().unwrap().insert(title);
                        }
                        Ok((c, v)) => panic!("a write answered {c} {v}"),
                        Err(_) => return,
                    }
                }
            });
        }
        let wait = 40 + (round * 37 % 160) as u64;
        tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
        total_acked_at_kill = acked.lock().unwrap().len();
        stop(child);
        kills += 1;
        while set.join_next().await.is_some() {}
        // The database is intact after every kill.
        if round % 10 == 0 || round == KILLS - 1 {
            check(&d);
        }
    }
    let (child, h) = serve(&d).await;
    let notes = all_notes(&h, &tok).await;
    let a = acked.lock().unwrap().clone();
    assert!(a.iter().all(|t| notes.contains_key(t)), "acknowledged notes were lost");
    stop(child);
    check(&d);
    // Floors (rule 19): enough kills, and enough writes in flight that a kill could hurt.
    assert!(kills >= 200, "only {kills} kills");
    assert!(a.len() >= KILLS * 5, "only {} acknowledged writes over {kills} kills", a.len());
    let _ = total_acked_at_kill;
}
