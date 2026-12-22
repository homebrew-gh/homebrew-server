//! Route classification (B §6): every route is registered with the credential it needs, in one
//! table, and one guard enforces it. `RouteTable::finish` returns the table so the sweep tests
//! can check every registered route.

use std::collections::BTreeMap;

use axum::body::{Body, Bytes};
use axum::extract::{Request, State as AxState};
use axum::handler::Handler;
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{on, MethodFilter, MethodRouter};
use axum::{Json, Router};
use serde_json::json;

use crate::auth::{self, Caller};
use crate::error::ApiError;
use crate::server::State;

/// A scope a token may hold (B §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Read,
    Draft,
    Write,
    Backlink,
    /// Another app of the suite, on the routes this app keeps for that and no others.
    Peer,
}

impl Scope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::Draft => "draft",
            Scope::Write => "write",
            Scope::Backlink => "backlink",
            Scope::Peer => "peer",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Scope::Read),
            "draft" => Some(Scope::Draft),
            "write" => Some(Scope::Write),
            "backlink" => Some(Scope::Backlink),
            "peer" => Some(Scope::Peer),
            _ => None,
        }
    }
}

/// The credential a route needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// No credential. A valid one, if sent, is still resolved and passed on.
    Public,
    /// No credential, but it sets cookies: the cookie-write checks apply (login, verify, logout).
    PublicCookieWrite,
    /// A person: a session or a per-request NIP-98 signature. Never a minted token.
    Session,
    /// Any caller holding this scope (a session holds every scope its person has).
    Token(Scope),
    /// A person whose account is an admin. Never a token.
    Admin,
}

impl Access {
    pub fn label(&self) -> String {
        match self {
            Access::Public => "none".into(),
            Access::PublicCookieWrite => "none (cookie write)".into(),
            Access::Session => "session".into(),
            Access::Token(s) => format!("token:{}", s.as_str()),
            Access::Admin => "admin session".into(),
        }
    }
}

/// Per-route options beyond the credential.
#[derive(Debug, Clone, Copy)]
pub struct RouteOpts {
    pub access: Access,
    /// Largest body accepted.
    pub max_body: usize,
    /// The body may be something other than JSON (file uploads).
    pub binary_body: bool,
}

impl RouteOpts {
    pub fn new(access: Access) -> Self {
        RouteOpts { access, max_body: 2 * 1024 * 1024, binary_body: false }
    }
}

#[derive(Debug, Clone)]
pub struct RouteEntry {
    pub method: Method,
    pub path: String,
    pub access: Access,
}

pub struct RouteTable {
    state: State,
    routes: BTreeMap<String, MethodRouter<State>>,
    entries: Vec<RouteEntry>,
}

/// The SHA-256 (hex) of the exact request body, for NIP-98 payload and step-up checks.
#[derive(Debug, Clone)]
pub struct BodyHash(pub String);

/// The client address after trusted-proxy handling.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub std::net::IpAddr);

/// What the guard learned about the request, for handlers.
#[derive(Clone)]
pub struct Ctx {
    pub caller: Option<Caller>,
    pub ip: std::net::IpAddr,
    pub body_hash: String,
    pub method: Method,
    /// The full URL at the public address (`<public url><path and query>`).
    pub url: String,
    /// The same path at every address the server answers at, the public one first.
    pub urls: Vec<String>,
    pub headers: HeaderMap,
}

impl Ctx {
    pub fn caller(&self) -> Result<&Caller, ApiError> {
        self.caller.as_ref().ok_or(ApiError::Unauthorized)
    }
}

fn filter(m: &Method) -> MethodFilter {
    match *m {
        Method::GET => MethodFilter::GET,
        Method::POST => MethodFilter::POST,
        Method::PUT => MethodFilter::PUT,
        Method::PATCH => MethodFilter::PATCH,
        Method::DELETE => MethodFilter::DELETE,
        Method::HEAD => MethodFilter::HEAD,
        _ => panic!("unsupported method {m}"),
    }
}

impl RouteTable {
    pub fn new(state: State) -> Self {
        RouteTable { state, routes: BTreeMap::new(), entries: vec![] }
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// Register `handler` at `method path` with `access`. `path` is relative to `/api/v1` unless
    /// it starts with `!` (then it is used as is, as `/mcp` is).
    pub fn add<H, T>(&mut self, method: Method, path: &str, access: Access, handler: H)
    where
        H: Handler<T, State>,
        T: 'static,
    {
        self.add_with(method, path, RouteOpts::new(access), handler)
    }

    pub fn add_with<H, T>(&mut self, method: Method, path: &str, opts: RouteOpts, handler: H)
    where
        H: Handler<T, State>,
        T: 'static,
    {
        let full = match path.strip_prefix('!') {
            Some(p) => p.to_string(),
            None => format!("/api/v1{path}"),
        };
        assert!(
            !self.entries.iter().any(|e| e.method == method && e.path == full),
            "route registered twice: {method} {full}"
        );
        let st = self.state.clone();
        let mr: MethodRouter<State> = on(filter(&method), handler).route_layer(axum::middleware::from_fn_with_state(
            st,
            move |s: AxState<State>, req: Request, next: Next| guard(s, opts, req, next),
        ));
        // axum 0.7 spells parameters `:name`; the table keeps BACKEND's `{name}`.
        let axum_path = full
            .split('/')
            .map(|seg| match seg.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
                Some(name) => format!(":{name}"),
                None => seg.to_string(),
            })
            .collect::<Vec<_>>()
            .join("/");
        let merged = match self.routes.remove(&axum_path) {
            Some(existing) => existing.merge(mr),
            None => mr,
        };
        self.routes.insert(axum_path, merged);
        self.entries.push(RouteEntry { method, path: full, access: opts.access });
    }

    pub fn finish(self) -> (Router, Vec<RouteEntry>) {
        let mut r: Router<State> = Router::new();
        for (path, mr) in self.routes {
            r = r.route(&path, mr);
        }
        let state = self.state.clone();
        let r = match state.cfg.web_root.clone() {
            Some(root) => r.fallback(move |uri: axum::http::Uri| crate::web::serve(root.clone(), uri)),
            None => r.fallback(|| async { ApiError::NotFound }),
        };
        let r = r.layer(axum::extract::DefaultBodyLimit::disable()).with_state(state.clone());
        *state.router.lock().unwrap() = Some(r.clone());
        (r, self.entries)
    }
}

fn is_write(m: &Method) -> bool {
    !matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// The one guard: resolves the credential, checks the route's class, the cookie-write rules and the
/// body limit, hashes the body, and hands handlers a `Ctx`.
async fn guard(AxState(state): AxState<State>, opts: RouteOpts, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let bytes: Bytes = match axum::body::to_bytes(body, opts.max_body).await {
        Ok(b) => b,
        Err(_) => return ApiError::TooLarge.into_response(),
    };
    let body_hash = crate::util::sha256_hex(&bytes);
    let peer = parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip())
        .unwrap_or(std::net::IpAddr::from([127, 0, 0, 1]));
    let ip = auth::client_ip(&state.cfg, peer, &parts.headers);
    let path_q = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let url = format!("{}{}", state.cfg.public_url, path_q);
    let urls = state.cfg.urls_for(path_q);

    let resolved = auth::resolve(&state, &parts.method, &urls, &parts.headers, &body_hash).await;
    let (caller, via_cookie, bad_credential) = match resolved {
        Ok(Some((c, cookie))) => (Some(c), cookie, false),
        Ok(None) => (None, false, false),
        Err(()) => (None, false, true),
    };

    // Cookie writes: a matching Origin and a JSON body.
    // A request carrying `Authorization` is not a cookie write: browsers never attach that header
    // cross-site on their own.
    let has_authorization = parts.headers.contains_key(header::AUTHORIZATION);
    let cookie_write = is_write(&parts.method) && (via_cookie || (opts.access == Access::PublicCookieWrite && !has_authorization));
    if cookie_write {
        let origin_ok = parts
            .headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(|o| state.cfg.is_own_origin(o))
            .unwrap_or(false);
        let ct_ok = bytes.is_empty()
            || opts.binary_body
            || parts
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/json"))
                .unwrap_or(false);
        if !origin_ok || !ct_ok {
            return ApiError::Forbidden.into_response();
        }
    }

    match opts.access {
        Access::Public | Access::PublicCookieWrite => {}
        Access::Session => match &caller {
            Some(c) if c.is_person() => {}
            _ => return ApiError::Unauthorized.into_response(),
        },
        Access::Token(scope) => match &caller {
            Some(c) if c.has_scope(scope) => {}
            Some(_) => return ApiError::Forbidden.into_response(),
            None => return ApiError::Unauthorized.into_response(),
        },
        Access::Admin => match &caller {
            Some(c) if c.is_person() && c.is_admin => {}
            Some(c) if c.is_person() => return ApiError::Forbidden.into_response(),
            _ => return ApiError::Unauthorized.into_response(),
        },
    }
    let _ = bad_credential; // a dead credential on a public route is anonymous (logout, accept)

    let ctx = Ctx { caller, ip, body_hash, method: parts.method.clone(), url, urls, headers: parts.headers.clone() };
    let mut req = Request::from_parts(parts, Body::from(bytes));
    req.extensions_mut().insert(ctx);
    next.run(req).await
}

pub fn origin_of(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) => u.origin().ascii_serialization(),
        Err(_) => url.trim_end_matches('/').to_string(),
    }
}

/// Parse a JSON body; anything that doesn't parse is `invalid request body` (never a type name).
pub fn json_body<T: serde::de::DeserializeOwned>(bytes: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(bytes).map_err(|_| ApiError::BadRequest(crate::error::bad::BODY))
}

/// Parse a JSON body that must be an object.
pub fn json_object(bytes: &Bytes) -> Result<serde_json::Map<String, serde_json::Value>, ApiError> {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(serde_json::Value::Object(m)) => Ok(m),
        _ => Err(ApiError::BadRequest(crate::error::bad::BODY)),
    }
}

pub fn register_common(t: &mut RouteTable) {
    t.add(Method::GET, "/health", Access::Public, health);
}

async fn health(AxState(s): AxState<State>) -> Response {
    (
        StatusCode::OK,
        Json(json!({"status": "ok", "app": s.app.name, "version": s.app.version, "contract": s.app.contract})),
    )
        .into_response()
}
