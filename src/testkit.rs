//! Shared test support (feature `testkit`): a test server on a temporary data folder with a fake
//! clock, a recording mailer and an adjustable outbound allowlist (TS §10.8's seams); people,
//! households and tokens of every kind; and the sweeps every app runs against its own route table
//! and record registry, each returning what it counted so callers assert a floor (B §16 rule 19).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::clock::Clock;
use crate::config::Config;
use crate::data::DataDir;
use crate::routes::{Access, RouteEntry, Scope};
use crate::server::{App, State};

pub const PUBLIC_URL: &str = "https://test.example";
pub const ORIGIN: &str = "https://test.example";
pub const PASSWORD: &str = "correct horse battery staple";

/// A temporary folder removed on drop.
#[derive(Debug)]
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("hbs-{tag}-{}", crate::util::new_id()));
        std::fs::create_dir_all(&p).expect("temp dir");
        TempDir(p)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone)]
pub struct Mail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

/// A person with a Nostr key, a password and a session.
#[derive(Clone)]
pub struct Person {
    pub id: String,
    pub username: String,
    pub keys: nostr::Keys,
    pub session: String,
}

impl Person {
    pub fn pubkey(&self) -> String {
        self.keys.public_key().to_hex()
    }
}

/// How a test request authenticates.
#[derive(Clone, Copy)]
pub enum Cred<'a> {
    None,
    /// `Authorization: Bearer`.
    Bearer(&'a str),
    /// The session cookie, with a matching `Origin` and JSON content type.
    Cookie(&'a str),
    /// The session cookie with a foreign `Origin`.
    CookieCrossSite(&'a str),
    /// A per-request NIP-98 signature with a `payload` tag.
    Nip98(&'a nostr::Keys),
}

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub json: Value,
}

impl Resp {
    pub fn code(&self) -> u16 {
        self.status.as_u16()
    }
    /// The `Set-Cookie` value for `name`, if set.
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.headers.get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).find_map(|c| {
            let first = c.split(';').next()?;
            let (k, v) = first.split_once('=')?;
            (k == name && !v.is_empty()).then(|| v.to_string())
        })
    }
}

pub struct TestServer {
    pub state: State,
    pub router: Router,
    pub routes: Vec<RouteEntry>,
    pub mail: Arc<Mutex<Vec<Mail>>>,
    /// Address the guard sees as the peer.
    pub peer: Mutex<std::net::IpAddr>,
    pub dir: TempDir,
}

impl TestServer {
    pub fn new(app: App) -> Self {
        Self::with_config(app, |_| {})
    }

    pub fn with_config(app: App, f: impl FnOnce(&mut Config)) -> Self {
        let dir = TempDir::new(app.name);
        let mut cfg = Config::for_app(app.name);
        cfg.public_url = PUBLIC_URL.into();
        cfg.timezone = "UTC".into();
        f(&mut cfg);
        Self::start(app, cfg, dir, Clock::fake()).expect("build state")
    }

    /// Stop this server and start it again on the same data folder, config and clock (what a
    /// process restart does). `Err` is what startup refused with.
    pub fn restart(self, app: App) -> Result<Self, (String, TempDir)> {
        let (cfg, clock, dir) = self.stop();
        Self::start(app, cfg, dir, clock)
    }

    /// Stop this server, releasing the data folder; returns what a restart needs.
    pub fn stop(self) -> (Config, Clock, TempDir) {
        let TestServer { state, router, dir, .. } = self;
        let cfg = state.cfg.clone();
        let clock = state.clock.clone();
        state.router.lock().unwrap().take();
        drop(router);
        drop(state);
        (cfg, clock, dir)
    }

    /// Start a server on `dir`.
    pub fn start(app: App, cfg: Config, dir: TempDir, clock: Clock) -> Result<Self, (String, TempDir)> {
        let data = match DataDir::open(dir.path(), app.name) {
            Ok(d) => d,
            Err(e) => return Err((e.to_string(), dir)),
        };
        let state = match crate::server::build(app, cfg, Some(data), clock) {
            Ok(s) => s,
            Err(e) => return Err((e, dir)),
        };
        let mail: Arc<Mutex<Vec<Mail>>> = Arc::default();
        let m2 = mail.clone();
        state.mailer.set_for_test(Arc::new(move |to: &str, subject: &str, body: &str| {
            m2.lock().unwrap().push(Mail { to: to.into(), subject: subject.into(), body: body.into() });
            Ok(())
        }));
        let (router, routes) = crate::server::router(&state);
        Ok(TestServer { state, router, routes, mail, peer: Mutex::new([203, 0, 113, 7].into()), dir })
    }

    pub fn app_name(&self) -> &'static str {
        self.state.app.name
    }

    pub fn set_peer(&self, ip: std::net::IpAddr) {
        *self.peer.lock().unwrap() = ip;
    }

    pub fn advance(&self, secs: u64) {
        self.state.clock.advance(std::time::Duration::from_secs(secs));
    }

    /// Run SQL directly (setup and inspection only).
    pub fn sql<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        self.state.db.with_conn(|c| f(c))
    }

    pub fn count(&self, sql: &str) -> i64 {
        self.sql(|c| c.query_row(sql, [], |r| r.get(0)).expect("count"))
    }

    pub async fn run_jobs(&self) {
        crate::jobs::run_until_idle(&self.state).await.expect("jobs");
    }

    /// A NIP-98 `Authorization` value for this request, signed now by the fake clock.
    pub fn nip98(&self, keys: &nostr::Keys, method: &str, url: &str, body: Option<&[u8]>) -> String {
        let ev = self.nip98_event(keys, method, url, body, self.state.clock.unix());
        format!("Nostr {}", crate::util::b64std(nostr::JsonUtil::as_json(&ev).as_bytes()))
    }

    pub fn nip98_event(&self, keys: &nostr::Keys, method: &str, url: &str, body: Option<&[u8]>, at: i64) -> nostr::Event {
        self.nip98_with(keys, method, url, body, None, at)
    }

    /// A NIP-98 event with an optional `challenge` tag.
    pub fn nip98_with(&self, keys: &nostr::Keys, method: &str, url: &str, body: Option<&[u8]>, challenge: Option<&str>, at: i64) -> nostr::Event {
        let mut tags = vec![
            nostr::Tag::parse(["u", url]).expect("tag"),
            nostr::Tag::parse(["method", method]).expect("tag"),
        ];
        if let Some(b) = body {
            tags.push(nostr::Tag::parse(["payload", &crate::util::sha256_hex(b)]).expect("tag"));
        }
        if let Some(c) = challenge {
            tags.push(nostr::Tag::parse(["challenge", c]).expect("tag"));
        }
        nostr::EventBuilder::new(nostr::Kind::HttpAuth, "")
            .tags(tags)
            .custom_created_at(nostr::Timestamp::from(at as u64))
            .sign_with_keys(keys)
            .expect("sign")
    }

    /// Send a request. `body` is JSON.
    pub async fn send(&self, method: &str, path: &str, cred: Cred<'_>, body: Option<&Value>) -> Resp {
        let bytes = body.map(|b| b.to_string().into_bytes());
        self.send_bytes(method, path, cred, bytes.as_deref(), body.map(|_| "application/json")).await
    }

    pub async fn send_bytes(&self, method: &str, path: &str, cred: Cred<'_>, body: Option<&[u8]>, content_type: Option<&str>) -> Resp {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(ct) = content_type {
            req = req.header(header::CONTENT_TYPE, ct);
        }
        let cookie_name = self.state.cfg.session_cookie();
        match cred {
            Cred::None => {}
            Cred::Bearer(t) => req = req.header(header::AUTHORIZATION, format!("Bearer {t}")),
            Cred::Cookie(t) => req = req.header(header::COOKIE, format!("{cookie_name}={t}")).header(header::ORIGIN, ORIGIN),
            Cred::CookieCrossSite(t) => req = req.header(header::COOKIE, format!("{cookie_name}={t}")).header(header::ORIGIN, "https://evil.example"),
            Cred::Nip98(k) => {
                let url = format!("{PUBLIC_URL}{path}");
                req = req.header(header::AUTHORIZATION, self.nip98(k, method, &url, Some(body.unwrap_or(b""))));
            }
        }
        let req = req.body(Body::from(body.map(|b| b.to_vec()).unwrap_or_default())).expect("request");
        self.raw(req).await
    }

    /// Send a prepared request (headers as given; the peer address is added).
    pub async fn raw(&self, req: Request<Body>) -> Resp {
        let peer = *self.peer.lock().unwrap();
        self.raw_from(req, peer).await
    }

    /// Send a prepared request from `peer`.
    pub async fn raw_from(&self, mut req: Request<Body>, peer: std::net::IpAddr) -> Resp {
        req.extensions_mut().insert(axum::extract::ConnectInfo(std::net::SocketAddr::new(peer, 40000)));
        let resp = self.router.clone().oneshot(req).await.expect("infallible");
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = axum::body::to_bytes(resp.into_body(), 128 * 1024 * 1024).await.expect("body");
        let json = serde_json::from_slice(&body).unwrap_or(Value::Null);
        Resp { status, headers, body, json }
    }

    pub async fn get(&self, path: &str, cred: Cred<'_>) -> Resp {
        self.send("GET", path, cred, None).await
    }

    pub async fn post(&self, path: &str, cred: Cred<'_>, body: &Value) -> Resp {
        self.send("POST", path, cred, Some(body)).await
    }

    pub async fn patch(&self, path: &str, cred: Cred<'_>, body: &Value) -> Resp {
        self.send("PATCH", path, cred, Some(body)).await
    }

    pub async fn delete(&self, path: &str, cred: Cred<'_>) -> Resp {
        self.send("DELETE", path, cred, None).await
    }

    /// A one-time challenge (`sign_in`, or `add_key`/`step_up` for `cred`).
    pub async fn challenge(&self, purpose: &str, cred: Cred<'_>) -> String {
        let r = self.post("/api/v1/auth/nostr/challenge", cred, &json!({"purpose": purpose})).await;
        assert_eq!(r.code(), 200, "challenge: {}", String::from_utf8_lossy(&r.body));
        r.json["challenge"].as_str().expect("challenge").to_string()
    }

    /// Nostr sign-in with `keys` (asks for the session in the body).
    pub async fn sign_in(&self, keys: &nostr::Keys) -> Resp {
        let c = self.challenge("sign_in", Cred::None).await;
        let url = format!("{PUBLIC_URL}/api/v1/auth/nostr/verify");
        let ev = self.nip98_with(keys, "POST", &url, None, Some(&c), self.state.clock.unix());
        let body = json!({"event": serde_json::from_str::<Value>(&nostr::JsonUtil::as_json(&ev)).unwrap(), "bearer": true});
        self.send_public("POST", "/api/v1/auth/nostr/verify", &body, None).await
    }

    /// A password login from the current peer, with an optional trusted-device cookie.
    pub async fn login(&self, ident: &str, password: &str, device: Option<&str>, remember: bool) -> Resp {
        let body = json!({"username": ident, "password": password, "bearer": true, "remember_device": remember});
        self.send_public("POST", "/api/v1/auth/login", &body, device).await
    }

    /// A password login from `peer` (safe to run concurrently with other peers).
    pub async fn login_from(&self, peer: std::net::IpAddr, ident: &str, password: &str, device: Option<&str>) -> Resp {
        let body = json!({"username": ident, "password": password, "bearer": true});
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, ORIGIN);
        if let Some(d) = device {
            req = req.header(header::COOKIE, format!("{}={d}", self.state.cfg.device_cookie()));
        }
        self.raw_from(req.body(Body::from(body.to_string())).expect("request"), peer).await
    }

    /// A remembered-device password login (PASSWORD) from an address no test limits.
    pub async fn login_with_remember(&self, ident: &str) -> Resp {
        let body = json!({"username": ident, "password": PASSWORD, "bearer": true, "remember_device": true});
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, ORIGIN)
            .body(Body::from(body.to_string()))
            .expect("request");
        let r = self.raw_from(req, [192, 0, 2, 250].into()).await;
        assert_eq!(r.code(), 200, "remembered login: {}", String::from_utf8_lossy(&r.body));
        r
    }

    /// Queue a job to run now.
    pub fn enqueue(&self, kind: &str, payload: Value) {
        let now = self.state.now();
        self.sql(|c| {
            let tx = c.unchecked_transaction().unwrap();
            crate::jobs::enqueue(&tx, &now, kind, None, &payload, None).unwrap();
            tx.commit().unwrap();
        });
    }

    /// A cookie-class public write done right: matching Origin, JSON, and the device cookie if any.
    pub async fn send_public(&self, method: &str, path: &str, body: &Value, device: Option<&str>) -> Resp {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, ORIGIN);
        if let Some(d) = device {
            req = req.header(header::COOKIE, format!("{}={d}", self.state.cfg.device_cookie()));
        }
        self.raw(req.body(Body::from(body.to_string())).expect("request")).await
    }

    /// A request with exactly these headers (no credential added).
    pub async fn send_with(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Resp {
        let mut req = Request::builder().method(method).uri(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        self.raw(req.body(Body::from(body.map(|b| b.to_vec()).unwrap_or_default())).expect("request")).await
    }

    /// A NIP-98 header value (`Nostr <base64>`) for an event.
    pub fn nip98_header(ev: &nostr::Event) -> String {
        format!("Nostr {}", crate::util::b64std(nostr::JsonUtil::as_json(ev).as_bytes()))
    }

    /// Does this bearer secret still work?
    pub async fn works(&self, secret: &str) -> bool {
        self.get("/api/v1/households", Cred::Bearer(secret)).await.code() == 200
    }

    /// A person with a key, a password and a session. Admins are server admins.
    pub fn person(&self, username: &str, admin: bool) -> Person {
        let keys = nostr::Keys::generate();
        let id = crate::util::new_id();
        let hash = crate::auth::password::hash(PASSWORD);
        let now = self.state.now();
        let pk = keys.public_key().to_hex();
        let st = self.state.clone();
        let session = self.sql(|c| {
            let tx = c.unchecked_transaction().unwrap();
            tx.execute(
                "INSERT INTO users (id, username, display_name, email, email_verified_utc, password_hash, role, created_utc)
                 VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, ?4)",
                params![id, username, format!("{username}@mail.example"), now, hash, if admin { "admin" } else { "member" }],
            )
            .unwrap();
            tx.execute("INSERT INTO user_nostr_keys (pubkey, user_id, label, added_utc) VALUES (?1, ?2, 'test', ?3)", params![pk, id, now]).unwrap();
            let s = crate::auth::create_session(&tx, &st, &id, Some(&pk), false, None, "test").unwrap();
            tx.commit().unwrap();
            s
        });
        Person { id, username: username.into(), keys, session }
    }

    /// A household owned by `owner`. Returns its id.
    pub fn household(&self, slug: &str, owner: &Person) -> String {
        let now = self.state.now();
        self.sql(|c| {
            let tx = c.unchecked_transaction().unwrap();
            let id = crate::accounts::create_household(&tx, &now, slug, slug, &owner.id).unwrap();
            tx.commit().unwrap();
            id
        })
    }

    pub fn join(&self, household_id: &str, p: &Person, role: &str) {
        let now = self.state.now();
        self.sql(|c| {
            c.execute(
                "INSERT INTO household_members (household_id, user_id, role, joined_utc) VALUES (?1, ?2, ?3, ?4)",
                params![household_id, p.id, role, now],
            )
            .unwrap();
        });
    }

    /// Mint a token directly. `households`: ids, or `["*"]`.
    pub fn mint(&self, p: &Person, kind: &str, scopes: &[&str], households: &[&str], vis: &[&str]) -> (String, String) {
        let secret = crate::util::random_secret();
        let id = crate::util::new_id();
        let now = self.state.now();
        self.sql(|c| {
            c.execute(
                "INSERT INTO auth_tokens (id, user_id, token_hash, kind, label, household_ids_json, allowed_visibilities_json, scopes_json, created_utc)
                 VALUES (?1, ?2, ?3, ?4, 'test', ?5, ?6, ?7, ?8)",
                params![id, p.id, crate::util::secret_hash(&secret), kind, json!(households).to_string(), json!(vis).to_string(), json!(scopes).to_string(), now],
            )
            .unwrap();
        });
        (id, secret)
    }

    /// Create a record over HTTP and return its JSON (asserts 201).
    pub async fn create(&self, cred: Cred<'_>, slug: &str, plural: &str, body: Value) -> Value {
        let r = self.post(&format!("/api/v1/households/{slug}/{plural}"), cred, &body).await;
        assert_eq!(r.code(), 201, "create {plural}: {} {}", r.code(), String::from_utf8_lossy(&r.body));
        r.json
    }

    /// Every page of the change feed from `cursor` (or the start). Returns (items in feed order,
    /// final cursor, pages). Each item is a changed record (`deleted` true or false) or a removal
    /// (`removed: true`).
    pub async fn feed_from(&self, cred: Cred<'_>, slug: &str, limit: usize, mut cursor: Option<String>) -> (Vec<Value>, String, usize) {
        let mut items = vec![];
        let mut pages = 0;
        loop {
            let mut p = format!("/api/v1/households/{slug}/changes?limit={limit}");
            if let Some(c) = &cursor {
                p.push_str(&format!("&cursor={c}"));
            }
            let r = self.get(&p, cred).await;
            assert_eq!(r.code(), 200, "changes: {}", String::from_utf8_lossy(&r.body));
            pages += 1;
            items.extend(page_items(&r.json));
            cursor = r.json["next_cursor"].as_str().map(str::to_string);
            if !r.json["more"].as_bool().unwrap_or(false) {
                break;
            }
            assert!(pages < 100_000, "feed never ended");
        }
        (items, cursor.unwrap_or_default(), pages)
    }

    pub async fn feed_all(&self, cred: Cred<'_>, slug: &str, limit: usize) -> (Vec<Value>, String, usize) {
        self.feed_from(cred, slug, limit, None).await
    }
}

/// One feed page's `changed` and `removed` merged in `pos` order; removals get `removed: true`.
pub fn page_items(page: &Value) -> Vec<Value> {
    let mut v: Vec<Value> = page["changed"].as_array().cloned().unwrap_or_default();
    for r in page["removed"].as_array().cloned().unwrap_or_default() {
        let mut r = r;
        r["removed"] = json!(true);
        v.push(r);
    }
    v.sort_by_key(|x| x["pos"].as_i64().unwrap_or(0));
    v
}

/// Apply feed items to a client copy: ref → record JSON.
pub fn apply_feed(copy: &mut std::collections::BTreeMap<String, Value>, items: &[Value]) {
    for it in items {
        let r = it["ref"].as_str().unwrap_or("").to_string();
        if it["removed"].as_bool().unwrap_or(false) || it["deleted"].as_bool().unwrap_or(false) {
            copy.remove(&r);
        } else {
            let mut rec = it.clone();
            if let Some(o) = rec.as_object_mut() {
                o.remove("pos");
                o.remove("deleted");
            }
            copy.insert(r, rec);
        }
    }
}

/// Fill `{slug}`, `{id}`, `{ref}` and any other parameter in a route path.
pub fn fill(path: &str, vals: &[(&str, &str)]) -> String {
    path.split('/')
        .map(|seg| match seg.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
            Some(name) => vals.iter().find(|(k, _)| *k == name).map(|(_, v)| v.to_string()).unwrap_or_else(crate::util::new_id),
            None => seg.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The route-class sweep (B §16 rule 7; TS `TestInvAuthRouteClassSweep`): every non-public route
/// refuses no credential, a token for a session or admin route, a token without the route's
/// scope, and a non-admin person on an admin route — before any handler runs. Returns how many
/// (route, caller) checks ran.
pub async fn route_class_sweep(ts: &TestServer, slug: &str, member: &Person, admin: &Person) -> usize {
    let (_, no_scope) = ts.mint(member, "api", &[], &["*"], &["private", "household"]);
    let (_, read_only) = ts.mint(member, "api", &["read"], &["*"], &["private", "household"]);
    let (_, all_api) = ts.mint(member, "api", &["read", "draft", "write"], &["*"], &["private", "household"]);
    let mut checks = 0;
    for e in &ts.routes {
        let path = fill(&e.path, &[("slug", slug)]);
        let m = e.method.as_str();
        let body = (e.method != Method::GET && e.method != Method::DELETE).then(|| json!({}));
        match e.access {
            Access::Public | Access::PublicCookieWrite => continue,
            Access::Session => {
                let r = ts.send(m, &path, Cred::None, body.as_ref()).await;
                assert_eq!(r.code(), 401, "{m} {} without credentials", e.path);
                let r = ts.send(m, &path, Cred::Bearer(&all_api), body.as_ref()).await;
                assert_eq!(r.code(), 401, "{m} {} with an api token", e.path);
                checks += 2;
            }
            Access::Admin => {
                let r = ts.send(m, &path, Cred::None, body.as_ref()).await;
                assert_eq!(r.code(), 401, "{m} {} without credentials", e.path);
                let r = ts.send(m, &path, Cred::Bearer(&all_api), body.as_ref()).await;
                assert!(r.code() == 401 || r.code() == 403, "{m} {} with an api token: {}", e.path, r.code());
                let r = ts.send(m, &path, Cred::Bearer(&member.session), body.as_ref()).await;
                assert_eq!(r.code(), 403, "{m} {} as a non-admin", e.path);
                let r = ts.send(m, &path, Cred::Bearer(&admin.session), body.as_ref()).await;
                assert!(r.code() != 401 && r.code() != 403, "{m} {} as an admin: {}", e.path, r.code());
                checks += 4;
            }
            Access::Token(scope) => {
                let r = ts.send(m, &path, Cred::None, body.as_ref()).await;
                assert_eq!(r.code(), 401, "{m} {} without credentials", e.path);
                let r = ts.send(m, &path, Cred::Bearer(&no_scope), body.as_ref()).await;
                assert_eq!(r.code(), 403, "{m} {} with a scopeless token", e.path);
                if scope != Scope::Read {
                    let r = ts.send(m, &path, Cred::Bearer(&read_only), body.as_ref()).await;
                    assert_eq!(r.code(), 403, "{m} {} with a read-only token", e.path);
                    checks += 1;
                }
                checks += 2;
            }
        }
    }
    checks
}

/// A world for the hidden-equals-missing sweep: a viewer, a hidden record of each type (another
/// member's private record), a record in another household, and missing ids.
pub struct HiddenWorld {
    pub slug: String,
    pub other_slug: String,
    pub viewer: Person,
    pub owner: Person,
    pub admin: Person,
    /// (type name, plural, hidden id in the viewer's household, id in the other household)
    pub hidden: Vec<(&'static str, &'static str, String, String)>,
}

/// The hidden-equals-missing sweep (B §16 rule 1; TS `TestInvPrivHiddenEqualsMissingSweep`): for
/// every route that addresses one record or ref, every caller kind gets byte-identical answers for
/// a hidden record and a missing one. `make` builds one record of each type for `owner` (private)
/// in `slug` and returns (type, plural, id). Returns the number of comparisons made.
pub async fn hidden_equals_missing_sweep(ts: &TestServer, w: &HiddenWorld) -> usize {
    let app = ts.app_name();
    let (_, viewer_api) = ts.mint(&w.viewer, "api", &["read", "draft", "write"], &["*"], &["private", "household"]);
    let (_, viewer_mcp) = ts.mint(&w.viewer, "mcp", &["read", "draft"], &["*"], &["private", "household"]);
    let callers: Vec<(&str, Cred)> = vec![
        ("viewer session", Cred::Bearer(&w.viewer.session)),
        ("viewer api token", Cred::Bearer(&viewer_api)),
        ("viewer mcp token", Cred::Bearer(&viewer_mcp)),
        ("admin session", Cred::Bearer(&w.admin.session)),
    ];
    let mut n = 0;
    for (tname, plural, hidden_id, other_id) in &w.hidden {
        let missing = crate::util::new_id();
        let per_type: Vec<&RouteEntry> = ts
            .routes
            .iter()
            .filter(|e| e.path.contains(&format!("/{plural}/{{id}}")) || e.path.contains("{ref}") || e.path.ends_with("/links") && e.path.starts_with("/api/v1/links"))
            .collect();
        for e in per_type {
            for (label, cred) in &callers {
                let m = e.method.as_str();
                let body = match (m, e.path.ends_with("/links")) {
                    ("POST", true) => Some(json!({"ref": format!("{app}:{tname}:{}", crate::util::new_id())})),
                    ("PATCH", _) => Some(json!({"expected_version": 1})),
                    ("POST", false) => Some(json!({})),
                    _ => None,
                };
                let path_for = |slug: &str, id: &str| {
                    let r = format!("{app}:{tname}:{id}");
                    let mut p = fill(&e.path, &[("slug", slug), ("id", id), ("ref", &r)]);
                    if p.ends_with("/links") && m == "DELETE" {
                        p.push_str(&format!("?ref={app}:{tname}:{}", crate::util::new_id()));
                    }
                    if p == "/api/v1/links" {
                        p.push_str(&format!("?ref={r}"));
                    }
                    p
                };
                let a = ts.send(m, &path_for(&w.slug, hidden_id), *cred, body.as_ref()).await;
                let b = ts.send(m, &path_for(&w.slug, &missing), *cred, body.as_ref()).await;
                assert_eq!((a.code(), &a.body), (b.code(), &b.body), "{label}: {m} {} hidden {tname} differs from missing", e.path);
                let c = ts.send(m, &path_for(&w.other_slug, other_id), *cred, body.as_ref()).await;
                let d = ts.send(m, &path_for(&w.other_slug, &missing), *cred, body.as_ref()).await;
                assert_eq!((c.code(), &c.body), (d.code(), &d.body), "{label}: {m} {} other household's {tname} differs from missing", e.path);
                n += 2;
            }
        }
        // Batch cards: hidden and missing refs are both left out.
        for (label, cred) in &callers {
            let refs = json!({"refs": [format!("{app}:{tname}:{hidden_id}"), format!("{app}:{tname}:{other_id}")]});
            let r = ts.post("/api/v1/cards", *cred, &refs).await;
            assert_eq!(r.code(), 200, "{label}: cards");
            assert_eq!(r.json["cards"], json!([]), "{label}: cards named a hidden record");
            n += 1;
        }
    }
    n
}

// ---- docs/openapi.json (B §6) ----

/// The credential a route needs, as `docs/openapi.json` names it in `x-access`.
pub fn access_name(a: Access) -> String {
    match a {
        Access::Public => "public".into(),
        Access::PublicCookieWrite => "public, sets cookies".into(),
        Access::Session => "session".into(),
        Access::Admin => "admin".into(),
        Access::Token(s) => format!("token:{}", s.as_str()),
    }
}

/// An OpenAPI 3.1 document for the registered routes: each operation names its credential in
/// `x-access`. `describe` gives a summary for each (method, path); the drift check ignores it.
pub fn openapi_doc(app: &App, routes: &[RouteEntry], describe: impl Fn(&str, &str) -> String) -> Value {
    let mut paths = serde_json::Map::new();
    let mut sorted: Vec<&RouteEntry> = routes.iter().collect();
    sorted.sort_by(|a, b| (&a.path, a.method.as_str()).cmp(&(&b.path, b.method.as_str())));
    for e in sorted {
        let params: Vec<Value> = e
            .path
            .split('/')
            .filter_map(|seg| seg.strip_prefix('{').and_then(|x| x.strip_suffix('}')))
            .map(|name| json!({"name": name, "in": "path", "required": true, "schema": {"type": "string"}}))
            .collect();
        let op_id = format!("{}{}", e.method.as_str().to_ascii_lowercase(), e.path.replace("/api/v1", "").replace(['{', '}'], "").replace(['/', '-', '.'], "_"));
        let mut op = json!({"operationId": op_id, "summary": describe(e.method.as_str(), &e.path), "x-access": access_name(e.access)});
        if !params.is_empty() {
            op["parameters"] = Value::Array(params);
        }
        let entry = paths.entry(e.path.clone()).or_insert_with(|| json!({}));
        entry[e.method.as_str().to_ascii_lowercase()] = op;
    }
    json!({
        "openapi": "3.1.0",
        "info": {"title": format!("{} API", app.name), "version": app.version},
        "paths": Value::Object(paths),
    })
}

/// Every (method, path, x-access) that differs between a stored `openapi.json` and the routes.
/// Empty: no drift. Summaries and anything else in the file are free text and not compared.
pub fn openapi_drift(doc: &Value, routes: &[RouteEntry]) -> Vec<String> {
    let mut want = std::collections::BTreeSet::new();
    for e in routes {
        want.insert(format!("{} {} [{}]", e.method, e.path, access_name(e.access)));
    }
    let mut have = std::collections::BTreeSet::new();
    if let Some(paths) = doc["paths"].as_object() {
        for (p, ops) in paths {
            for (m, op) in ops.as_object().into_iter().flatten() {
                have.insert(format!("{} {p} [{}]", m.to_ascii_uppercase(), op["x-access"].as_str().unwrap_or("?")));
            }
        }
    }
    let mut out: Vec<String> = want.difference(&have).map(|x| format!("not in openapi.json: {x}")).collect();
    out.extend(have.difference(&want).map(|x| format!("in openapi.json but not served: {x}")));
    out
}
