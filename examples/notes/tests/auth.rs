//! BACKEND §16 rules 6 (tokens can't become people), 7 (every route classified), 8 (step-up and
//! credential removal), 9 (NIP-98 bound to the server's own URL) and 11 (cookie writes). Ported
//! from TimeStamp's `inv_auth_*_test.go` and `inv_p3_mcp_test.go`.
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::routes::Access;
use homebrew_server::testkit::{route_class_sweep, Resp, ORIGIN, PASSWORD, PUBLIC_URL};

const NEW_PASSWORD: &str = "brand new password nine";

fn invite_token(r: &Resp) -> String {
    let link = r.json["link"].as_str().unwrap_or_else(|| panic!("no invitation link: {}", r.json));
    link.split("#token=").nth(1).unwrap().to_string()
}

fn members(ts: &TestServer, hid: &str, uid: &str) -> i64 {
    ts.sql(|c| c.query_row("SELECT count(*) FROM household_members WHERE household_id = ?1 AND user_id = ?2", [hid, uid], |r| r.get(0)).unwrap())
}

fn tokens_of(ts: &TestServer, uid: &str) -> i64 {
    ts.sql(|c| c.query_row("SELECT count(*) FROM auth_tokens WHERE user_id = ?1", [uid], |r| r.get(0)).unwrap())
}

async fn mint(ts: &TestServer, session: &str, body: Value) -> String {
    let r = ts.post("/api/v1/auth/tokens", Cred::Bearer(session), &body).await;
    assert_eq!(r.code(), 201, "mint {body}: {}", String::from_utf8_lossy(&r.body));
    r.json["token"].as_str().unwrap().to_string()
}

// ---- Rule 6 ----

#[tokio::test]
async fn ts_TestInvAuthInvitationAcceptNeverTurnsTokensIntoSessions() {
    let w = world();
    let ts = &w.ts;
    let sam = &w.stranger; // has a verified email: sam@mail.example
    let mut n = 0;
    for (name, body) in [
        ("ro-mcp", json!({"kind": "mcp", "label": "tv", "scopes": ["read"]})),
        ("api-rw", json!({"kind": "api", "label": "rw", "scopes": ["read", "write"], "allowed_visibilities": ["household"]})),
        ("peer-app", json!({"kind": "peer_app", "label": "peer", "scopes": ["read"]})),
    ] {
        let tok = mint(ts, &sam.session, body).await;
        let slug = format!("n4-{name}");
        let r = ts.post("/api/v1/households", b(&w.owner), &json!({"slug": slug, "title": slug})).await;
        assert_eq!(r.code(), 201, "{}", String::from_utf8_lossy(&r.body));
        let hid = ts.sql(|c| c.query_row("SELECT id FROM households WHERE slug = ?1", [&slug], |r| r.get::<_, String>(0)).unwrap());
        let inv = ts.post(&format!("/api/v1/households/{slug}/invitations"), b(&w.owner), &json!({"email": "sam@mail.example", "role": "contributor"})).await;
        assert_eq!(inv.code(), 201, "{}", String::from_utf8_lossy(&inv.body));
        let before = tokens_of(ts, &sam.id);
        let r = ts.post("/api/v1/invitations/accept", Cred::Bearer(&tok), &json!({"token": invite_token(&inv)})).await;
        assert!(r.code() == 401 || r.code() == 403, "{name} token was accepted as the caller of /invitations/accept: {}", r.code());
        assert!(r.cookie(&ts.state.cfg.session_cookie()).is_none() && r.json.get("token").is_none(), "{name} token minted a session");
        assert_eq!(members(ts, &hid, &sam.id), 0, "{name} token alone made sam a member");
        assert_eq!(tokens_of(ts, &sam.id), before);
        n += 1;
    }
    // A per-request NIP-98 caller is a person: allowed, and it mints nothing.
    let r = ts.post("/api/v1/households", b(&w.owner), &json!({"slug": "n4-nip98", "title": "x"})).await;
    assert_eq!(r.code(), 201);
    let hid = ts.sql(|c| c.query_row("SELECT id FROM households WHERE slug = 'n4-nip98'", [], |r| r.get::<_, String>(0)).unwrap());
    let inv = ts.post("/api/v1/households/n4-nip98/invitations", b(&w.owner), &json!({"email": "sam@mail.example", "role": "reader"})).await;
    let before = tokens_of(ts, &sam.id);
    let r = ts.post("/api/v1/invitations/accept", Cred::Nip98(&sam.keys), &json!({"token": invite_token(&inv)})).await;
    assert!(r.code() < 400, "over-block: sam's own NIP-98 request could not accept: {} {}", r.code(), String::from_utf8_lossy(&r.body));
    assert_eq!(members(ts, &hid, &sam.id), 1);
    assert_eq!(tokens_of(ts, &sam.id), before, "a signed-in accept minted something");
    // A session caller: membership only, no second session.
    let r = ts.post("/api/v1/households", b(&w.owner), &json!({"slug": "n4-session", "title": "x"})).await;
    assert_eq!(r.code(), 201);
    let hid = ts.sql(|c| c.query_row("SELECT id FROM households WHERE slug = 'n4-session'", [], |r| r.get::<_, String>(0)).unwrap());
    let inv = ts.post("/api/v1/households/n4-session/invitations", b(&w.owner), &json!({"email": "sam@mail.example", "role": "reader"})).await;
    let before = tokens_of(ts, &sam.id);
    let r = ts.post("/api/v1/invitations/accept", Cred::Cookie(&sam.session), &json!({"token": invite_token(&inv)})).await;
    assert!(r.code() < 400, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(members(ts, &hid, &sam.id), 1);
    assert_eq!(tokens_of(ts, &sam.id), before);
    // Again: already a member is 409.
    let inv = ts.post("/api/v1/households/n4-session/invitations", b(&w.owner), &json!({"email": "sam@mail.example", "role": "reader"})).await;
    let r = ts.post("/api/v1/invitations/accept", Cred::Cookie(&sam.session), &json!({"token": invite_token(&inv)})).await;
    assert_eq!(r.code(), 409);
    // Anonymous, for an existing account's verified address: 401, the password is never checked.
    let r = ts.post("/api/v1/households", b(&w.owner), &json!({"slug": "n4-anon", "title": "x"})).await;
    assert_eq!(r.code(), 201);
    let inv = ts.post("/api/v1/households/n4-anon/invitations", b(&w.owner), &json!({"email": "ada@mail.example", "role": "reader"})).await;
    let t = invite_token(&inv);
    ts.state.limiter.set_password_limits(1, 1, 1);
    for (what, extra) in [("no credential", json!({})), ("wrong password", json!({"password": "wrong wrong wrong"})), ("right password", json!({"password": PASSWORD}))] {
        let mut body = json!({"token": t, "username": "ada2", "display_name": "Ada"});
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let r = ts.send_public("POST", "/api/v1/invitations/accept", &body, None).await;
        assert_eq!(r.code(), 401, "anonymous accept for an existing account ({what})");
        assert!(r.cookie(&ts.state.cfg.session_cookie()).is_none());
    }
    // ...and that burned no password attempt: ada can still sign in.
    assert_eq!(ts.login("ada", PASSWORD, None, false).await.code(), 200);
    assert!(n == 3);
}

#[tokio::test]
async fn ts_TestInvAuthTokenMintingRules() {
    let w = world();
    let ts = &w.ts;
    let s = &w.owner.session;
    for bad in [
        json!({"kind": "session", "label": "s"}),
        json!({"kind": "device", "label": "s"}),
        json!({"kind": "email_verify", "label": "s"}),
        json!({"kind": "api", "label": "s", "scopes": ["admin"]}),
        json!({"kind": "api", "label": "s", "scopes": ["backlink"]}),
        json!({"kind": "mcp", "label": "s", "scopes": ["write"]}),
        json!({"kind": "peer_app", "label": "s", "scopes": ["write"]}),
        json!({"kind": "api", "label": "s", "allowed_visibilities": ["everyone"]}),
        json!({"kind": "api", "label": "s", "allowed_visibilities": []}),
        json!({"kind": "api", "label": "s", "expires_utc": "2000-01-01T00:00:00Z"}),
        json!({"kind": "api", "label": "s", "expires_utc": "soon"}),
        json!({"kind": "api", "label": ""}),
        json!({"kind": "api", "label": "s", "households": ["away"]}),
    ] {
        let r = ts.post("/api/v1/auth/tokens", Cred::Bearer(s), &bad).await;
        assert_ne!(r.code(), 201, "minted a token that must be refused: {bad}");
        assert!(r.code() < 500);
    }
    let r = ts.post("/api/v1/auth/tokens", Cred::Bearer(s), &json!({"kind": "peer_app", "label": "bl", "scopes": ["backlink"]})).await;
    assert_eq!(r.code(), 201, "a backlink peer token can't be minted");
    // A minted token can never mint or manage tokens, whatever its scopes.
    let full = mint(ts, s, json!({"kind": "api", "label": "full", "scopes": ["read", "draft", "write"], "allowed_visibilities": ["private", "household"]})).await;
    let r = ts.post("/api/v1/auth/tokens", Cred::Bearer(&full), &json!({"kind": "api", "label": "child"})).await;
    assert!(r.code() == 401 || r.code() == 403, "a full api token minted another token: {}", r.code());
    assert_eq!(ts.get("/api/v1/auth/tokens", Cred::Bearer(&full)).await.code(), 401);
    // The secret is shown once; only its hash is stored.
    let l = ts.get("/api/v1/auth/tokens", Cred::Bearer(s)).await;
    assert!(!String::from_utf8_lossy(&l.body).contains(&full));
    assert_eq!(ts.count(&format!("SELECT count(*) FROM auth_tokens WHERE token_hash = '{full}'")), 0);
    // An expired token stops working.
    let exp = homebrew_server::clock::fmt_utc(ts.state.clock.now() + time::Duration::hours(1));
    let short = mint(ts, s, json!({"kind": "api", "label": "short", "expires_utc": exp})).await;
    assert!(ts.works(&short).await);
    ts.advance(3601);
    assert!(!ts.works(&short).await, "an expired token still works");
}

#[tokio::test]
async fn ts_TestInvP3MCPOnlyAcceptsMCPKeys() {
    let w = world();
    let ts = &w.ts;
    let path = ts.routes.iter().find(|e| e.path.ends_with("/mcp")).expect("an MCP route").path.clone();
    let path = path.trim_start_matches('!').to_string();
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    let (_, mcp) = ts.mint(&w.owner, "mcp", &["read", "draft"], &["*"], &["household"]);
    let (_, api) = ts.mint(&w.owner, "api", &["read", "draft", "write"], &["*"], &["private", "household"]);
    let (_, peer) = ts.mint(&w.owner, "peer_app", &["read"], &["*"], &["household"]);
    let r = ts.post(&path, Cred::Bearer(&mcp), &list).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json["result"]["tools"].as_array().unwrap().len() >= 6);
    for (who, cred) in [("an api key", Cred::Bearer(&api)), ("a peer key", Cred::Bearer(&peer)), ("a session", b(&w.owner)), ("a session cookie", Cred::Cookie(&w.owner.session)), ("NIP-98", Cred::Nip98(&w.owner.keys))] {
        let r = ts.post(&path, cred, &list).await;
        assert_eq!(r.code(), 403, "MCP accepted {who}");
    }
    assert_eq!(ts.post(&path, Cred::None, &list).await.code(), 401);
    // An MCP key's writes are drafts only, through the tools and directly.
    assert_eq!(ts.post("/api/v1/households/home/notes", Cred::Bearer(&mcp), &json!({"title": "x"})).await.code(), 403);
    let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "create_draft", "arguments": {"household": "home", "record_type": "note", "content": {"title": "from mcp"}}}});
    let r = ts.post(&path, Cred::Bearer(&mcp), &call).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(ts.count("SELECT count(*) FROM drafts"), 1);
    assert_eq!(ts.count("SELECT count(*) FROM notes"), 0);
}

// ---- Rule 7 ----

/// The routes anyone may call. Any other public route is a mistake.
const PUBLIC: &[&str] = &[
    "POST /api/v1/auth/nostr/challenge",
    "POST /api/v1/auth/nostr/verify",
    "POST /api/v1/auth/login",
    "POST /api/v1/auth/logout",
    "POST /api/v1/auth/password-reset",
    "POST /api/v1/auth/password-reset/confirm",
    "POST /api/v1/auth/email-verify/confirm",
    "POST /api/v1/auth/device/authorize",
    "POST /api/v1/auth/device/token",
    "POST /api/v1/invitations/accept",
    "GET /api/v1/health",
    "GET /api/v1/meta",
    "GET /api/v1/openapi.json",
];

#[tokio::test]
async fn ts_TestInvAuthRouteTableCoversEveryRegisteredRoute() {
    let w = world();
    let ts = &w.ts;
    let mut seen = std::collections::HashSet::new();
    for e in &ts.routes {
        let key = format!("{} {}", e.method, e.path);
        assert!(seen.insert(key.clone()), "{key} is registered twice");
        if matches!(e.access, Access::Public | Access::PublicCookieWrite) {
            assert!(PUBLIC.contains(&key.as_str()), "{key} is public but not on the public list");
        }
    }
    // Every route the app's record types imply is in the table.
    for plural in ["notes", "items"] {
        for (m, p) in [("GET", ""), ("POST", ""), ("GET", "/{id}"), ("PATCH", "/{id}"), ("DELETE", "/{id}"), ("POST", "/{id}/restore")] {
            let key = format!("{m} /api/v1/households/{{slug}}/{plural}{p}");
            assert!(seen.contains(&key), "{key} is missing from the route table");
        }
    }
    // A request outside the table answers 404, never an unclassified handler.
    for (m, p) in [("GET", "/api/v1/nosuch"), ("POST", "/api/v1/households/home/nosuch"), ("DELETE", "/api/v1/households/home/notes"), ("PUT", "/api/v1/auth/login")] {
        let r = ts.send(m, p, b(&w.owner), None).await;
        assert!(r.code() == 404 || r.code() == 405, "{m} {p} answered {}", r.code());
    }
    assert!(ts.routes.len() >= 60);
}

#[tokio::test]
async fn ts_TestInvAuthRouteClassSweep() {
    let w = world();
    let n = route_class_sweep(&w.ts, "home", &w.member, &w.admin).await;
    assert!(n >= 150, "the route-class sweep made only {n} checks");
}

// ---- Rule 8 ----

fn step_up_name(ts: &TestServer) -> String {
    ts.state.cfg.step_up_header()
}

#[tokio::test]
async fn ts_TestInvAuthCredentialChangesRequireStepUp() {
    let w = world();
    let ts = &w.ts;
    let k2 = nostr::Keys::generate();
    let addkey = |ts: &TestServer, c: String| {
        let ev = ts.nip98_with(&k2, "POST", &format!("{PUBLIC_URL}/api/v1/me/nostr-keys"), None, Some(&c), ts.state.clock.unix());
        serde_json::from_str::<Value>(&nostr::JsonUtil::as_json(&ev)).unwrap()
    };
    let other = nostr::Keys::generate().public_key().to_hex();
    ts.sql(|c| c.execute("INSERT INTO user_nostr_keys (pubkey, user_id, label, added_utc) VALUES (?1, ?2, 'x', '2026-01-01T00:00:00Z')", [&other, &w.owner.id]).unwrap());
    let c = ts.challenge("add_key", b(&w.owner)).await;
    let ev = addkey(ts, c);
    let cases: Vec<(&str, String, Value)> = vec![
        ("PATCH", "/api/v1/me/profile".into(), json!({"password": NEW_PASSWORD})),
        ("PATCH", "/api/v1/me/profile".into(), json!({"password": null})),
        ("PATCH", "/api/v1/me/profile".into(), json!({"email": "new@mail.example"})),
        ("PATCH", "/api/v1/me/profile".into(), json!({"email_reset_allowed": false})),
        ("POST", "/api/v1/me/nostr-keys".into(), json!({"event": ev, "label": "k2"})),
        ("DELETE", format!("/api/v1/me/nostr-keys/{other}"), json!({})),
        ("PATCH", format!("/api/v1/households/home/members/{}", w.member.id), json!({"role": "reader"})),
        ("DELETE", format!("/api/v1/households/home/members/{}", w.member.id), json!({})),
    ];
    let snapshot = || ts.sql(|c| c.query_row("SELECT (SELECT group_concat(password_hash || email || email_reset_allowed) FROM users) || (SELECT count(*) FROM user_nostr_keys) || (SELECT group_concat(role) FROM household_members)", [], |r| r.get::<_, String>(0)).unwrap());
    let before = snapshot();
    let mut bodies = std::collections::HashSet::new();
    for (m, p, body) in &cases {
        for (what, extra) in [("a session alone", json!({})), ("a wrong password", json!({"current_password": "not the password"})), ("an empty password", json!({"current_password": ""}))] {
            let mut bd = body.clone();
            bd.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            let r = ts.send(m, p, b(&w.owner), Some(&bd)).await;
            assert_eq!(r.code(), 403, "{m} {p} with {what}: {}", String::from_utf8_lossy(&r.body));
            bodies.insert(r.body.clone());
        }
    }
    assert_eq!(bodies.len(), 1, "failed step-ups answer differently: {bodies:?}");
    assert_eq!(snapshot(), before, "a refused credential change changed something");
    // A display name needs no step-up.
    assert_eq!(ts.patch("/api/v1/me/profile", b(&w.owner), &json!({"display_name": "Olive O."})).await.code(), 200);
    // With the current password each one works.
    let r = ts.patch(&format!("/api/v1/households/home/members/{}", w.member.id), b(&w.owner), &json!({"role": "reader", "current_password": PASSWORD})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    let c = ts.challenge("add_key", b(&w.owner)).await;
    let used = addkey(ts, c);
    let r = ts.post("/api/v1/me/nostr-keys", b(&w.owner), &json!({"event": used, "current_password": PASSWORD})).await;
    assert_eq!(r.code(), 201, "{}", String::from_utf8_lossy(&r.body));
    let r = ts.patch("/api/v1/me/profile", b(&w.owner), &json!({"password": NEW_PASSWORD, "current_password": PASSWORD})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    // A key another account has is a 409, and the add_key challenge is single-use.
    let c = ts.challenge("add_key", b(&w.member)).await;
    let ev = addkey(ts, c);
    let r = ts.post("/api/v1/me/nostr-keys", b(&w.member), &json!({"event": ev, "current_password": PASSWORD})).await;
    assert_eq!(r.code(), 409);
    ts.sql(|c| c.execute("DELETE FROM user_nostr_keys WHERE pubkey = ?1", [k2.public_key().to_hex()]).unwrap());
    let r = ts.post("/api/v1/me/nostr-keys", b(&w.owner), &json!({"event": used, "current_password": NEW_PASSWORD})).await;
    assert_eq!(r.code(), 400, "a used add_key challenge worked twice: {}", String::from_utf8_lossy(&r.body));
    let _ = ev;
}

#[tokio::test]
async fn ts_TestInvAuthR4StepUpProofBinding() {
    let w = world();
    let ts = &w.ts;
    let hdr = step_up_name(ts);
    let path = "/api/v1/me/profile";
    let url = format!("{PUBLIC_URL}{path}");
    let body = json!({"email_reset_allowed": false}).to_string();
    let stranger_keys = nostr::Keys::generate();
    let now = ts.state.clock.unix();
    let send = |h: String| {
        let body = body.clone();
        let auth = format!("Bearer {}", w.owner.session);
        let hdr = hdr.clone();
        async move { ts.send_with("PATCH", path, &[("authorization", &auth), ("content-type", "application/json"), (&hdr, &h)], Some(body.as_bytes())).await }
    };
    let k = &w.owner.keys;
    let bb = body.as_bytes();
    let sign_in_ch = ts.challenge("sign_in", Cred::None).await;
    let other_user_ch = ts.challenge("step_up", b(&w.member)).await;
    let mut cases = vec![];
    let c = ts.challenge("step_up", b(&w.owner)).await;
    cases.push(("another URL", ts.nip98_with(k, "PATCH", &format!("{PUBLIC_URL}/api/v1/me/devices"), Some(bb), Some(&c), now)));
    let c = ts.challenge("step_up", b(&w.owner)).await;
    cases.push(("another host", ts.nip98_with(k, "PATCH", "https://evil.example/api/v1/me/profile", Some(bb), Some(&c), now)));
    let c = ts.challenge("step_up", b(&w.owner)).await;
    cases.push(("another method", ts.nip98_with(k, "POST", &url, Some(bb), Some(&c), now)));
    let c = ts.challenge("step_up", b(&w.owner)).await;
    cases.push(("another body", ts.nip98_with(k, "PATCH", &url, Some(b"{}"), Some(&c), now)));
    let c = ts.challenge("step_up", b(&w.owner)).await;
    cases.push(("no body hash", ts.nip98_with(k, "PATCH", &url, None, Some(&c), now)));
    cases.push(("no challenge", ts.nip98_with(k, "PATCH", &url, Some(bb), None, now)));
    cases.push(("a sign-in challenge", ts.nip98_with(k, "PATCH", &url, Some(bb), Some(&sign_in_ch), now)));
    cases.push(("another person's challenge", ts.nip98_with(k, "PATCH", &url, Some(bb), Some(&other_user_ch), now)));
    let c = ts.challenge("step_up", b(&w.owner)).await;
    cases.push(("a key not on the account", ts.nip98_with(&stranger_keys, "PATCH", &url, Some(bb), Some(&c), now)));
    let c = ts.challenge("step_up", b(&w.owner)).await;
    cases.push(("too old", ts.nip98_with(k, "PATCH", &url, Some(bb), Some(&c), now - 120)));
    let c = ts.challenge("step_up", b(&w.owner)).await;
    cases.push(("from the future", ts.nip98_with(k, "PATCH", &url, Some(bb), Some(&c), now + 120)));
    let c = ts.challenge("step_up", b(&w.owner)).await;
    cases.push(("another person's key", ts.nip98_with(&w.member.keys, "PATCH", &url, Some(bb), Some(&c), now)));
    let n = cases.len();
    for (what, ev) in cases {
        let r = send(TestServer::nip98_header(&ev)).await;
        assert_eq!((r.code(), r.json.clone()), (403, json!({"error": "forbidden"})), "a step-up with {what} was accepted");
    }
    assert_eq!(ts.count("SELECT count(*) FROM users WHERE email_reset_allowed = 0"), 0);
    // The right proof works once.
    let c = ts.challenge("step_up", b(&w.owner)).await;
    let ev = ts.nip98_with(k, "PATCH", &url, Some(bb), Some(&c), now);
    let r = send(TestServer::nip98_header(&ev)).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    let r = send(TestServer::nip98_header(&ev)).await;
    assert_eq!(r.code(), 403, "a step-up challenge worked twice");
    // A challenge expires.
    let c = ts.challenge("step_up", b(&w.owner)).await;
    ts.advance(301);
    let ev = ts.nip98_with(k, "PATCH", &url, Some(bb), Some(&c), ts.state.clock.unix());
    assert_eq!(send(TestServer::nip98_header(&ev)).await.code(), 403);
    // Only a person can ask for a step-up challenge.
    let (_, api) = ts.mint(&w.owner, "api", &["read", "write"], &["*"], &["household"]);
    assert_eq!(ts.post("/api/v1/auth/nostr/challenge", Cred::Bearer(&api), &json!({"purpose": "step_up"})).await.code(), 401);
    assert!(n >= 12);
}

#[tokio::test]
async fn ts_TestInvAuthKeyRemovalEndsItsSessionsAndMintedTokens() {
    let w = world();
    let ts = &w.ts;
    let kb = nostr::Keys::generate();
    ts.sql(|c| c.execute("INSERT INTO user_nostr_keys (pubkey, user_id, label, added_utc) VALUES (?1, ?2, 'B', '2026-01-01T00:00:00Z')", [kb.public_key().to_hex(), w.owner.id.clone()]).unwrap());
    let sa = ts.sign_in(&w.owner.keys).await;
    let sess_a = sa.json["token"].as_str().expect("key A session").to_string();
    let minted_a = mint(ts, &sess_a, json!({"kind": "api", "label": "fromA", "scopes": ["read", "write"]})).await;
    let sess_b = ts.sign_in(&kb).await.json["token"].as_str().expect("key B session").to_string();
    let sess_pw = ts.login("olive", PASSWORD, None, false).await.json["token"].as_str().expect("password session").to_string();
    let minted_pw = mint(ts, &sess_pw, json!({"kind": "mcp", "label": "frompw"})).await;
    // Two trusted devices; another person's device must survive.
    let dev1 = ts.login_with_remember("olive").await.cookie(&ts.state.cfg.device_cookie()).expect("device 1");
    let dev2 = ts.login_with_remember("olive").await.cookie(&ts.state.cfg.device_cookie()).expect("device 2");
    let dev_other = ts.login_with_remember("max").await.cookie(&ts.state.cfg.device_cookie()).expect("other person's device");
    assert!(device_live(ts, &dev1) && device_live(ts, &dev2) && device_live(ts, &dev_other));
    let r = ts.send("DELETE", &format!("/api/v1/me/nostr-keys/{}", w.owner.pubkey()), Cred::Nip98(&kb), None).await;
    assert_eq!(r.code(), 204, "removing key A with a NIP-98 step-up from key B: {}", String::from_utf8_lossy(&r.body));
    for (what, t) in [("key A's session", &sess_a), ("a token minted by key A's session", &minted_a), ("the first session (key A)", &w.owner.session)] {
        assert!(!ts.works(t).await, "{what} still works after key A was removed");
    }
    for (what, t) in [("key B's session", &sess_b), ("the password session", &sess_pw), ("a token minted by the password session", &minted_pw)] {
        assert!(ts.works(t).await, "{what} was revoked by removing an unrelated key");
    }
    assert_ne!(ts.sign_in(&w.owner.keys).await.code(), 200, "removed key A can still sign in");
    assert!(!device_live(ts, &dev1) && !device_live(ts, &dev2), "a trusted device survives a key's removal");
    assert!(device_live(ts, &dev_other), "another person's trusted device was revoked");
    // The last way in can't be removed: a clean 409.
    let r = ts.patch("/api/v1/me/profile", Cred::Bearer(&sess_b), &json!({"password": null, "current_password": PASSWORD})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    let r = ts.send("DELETE", &format!("/api/v1/me/nostr-keys/{}", kb.public_key().to_hex()), Cred::Nip98(&kb), None).await;
    assert_eq!((r.code(), r.json.clone()), (409, json!({"error": "conflict"})));
    assert!(ts.sign_in(&kb).await.code() == 200);
}

#[tokio::test]
async fn ts_TestInvAuthPasswordChangeRevokesOthersKeepsCurrent() {
    let w = world();
    let ts = &w.ts;
    let cur = ts.login("olive", PASSWORD, None, false).await.json["token"].as_str().unwrap().to_string();
    let minted_cur = mint(ts, &cur, json!({"kind": "api", "label": "m"})).await;
    let minted_other = mint(ts, &w.owner.session, json!({"kind": "mcp", "label": "m2"})).await;
    let r = ts.patch("/api/v1/me/profile", Cred::Bearer(&cur), &json!({"password": NEW_PASSWORD, "current_password": PASSWORD})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(ts.works(&cur).await, "the session that changed the password was revoked");
    for (what, t) in [("the other session", &w.owner.session), ("a token minted by this session", &minted_cur), ("a token minted by the other session", &minted_other)] {
        assert!(!ts.works(t).await, "{what} survives a password change");
    }
    assert_eq!(ts.login("olive", PASSWORD, None, false).await.code(), 401, "the old password still signs in");
    assert_eq!(ts.login("olive", NEW_PASSWORD, None, false).await.code(), 200);
    // Other people are untouched.
    assert!(ts.works(&w.member.session).await);
}

fn device_live(ts: &TestServer, secret: &str) -> bool {
    let h = homebrew_server::util::secret_hash(secret);
    ts.count(&format!("SELECT count(*) FROM trusted_devices WHERE token_hash = '{h}'")) == 1
}

#[tokio::test]
async fn ts_TestInvAuthR4DeviceRevocation() {
    let dev_cookie = |ts: &TestServer, r: &Resp| r.cookie(&ts.state.cfg.device_cookie()).expect("a trusted-device cookie");
    // Logout revokes that device and only that one.
    {
        let w = world();
        let ts = &w.ts;
        let mut devs = vec![];
        let mut sessions = vec![];
        for i in 0..3 {
            ts.set_peer([192, 0, 2, 20 + i].into());
            let r = ts.login("olive", PASSWORD, None, true).await;
            sessions.push(r.cookie(&ts.state.cfg.session_cookie()).unwrap());
            devs.push(dev_cookie(ts, &r));
        }
        let cookie = format!("{}={}; {}={}", ts.state.cfg.session_cookie(), sessions[0], ts.state.cfg.device_cookie(), devs[0]);
        let r = ts.send_with("POST", "/api/v1/auth/logout", &[("cookie", &cookie), ("origin", ORIGIN)], None).await;
        assert_eq!(r.code(), 200);
        assert!(r.headers.get_all("set-cookie").iter().any(|c| c.to_str().unwrap().starts_with(&format!("{}=;", ts.state.cfg.device_cookie()))), "logout did not clear the device cookie");
        assert!(!device_live(ts, &devs[0]), "the logged-out device survives");
        assert!(device_live(ts, &devs[1]) && device_live(ts, &devs[2]), "logout revoked another device");
        // The revoked device no longer lifts the shared limits.
        ts.state.limiter.set_password_limits(2, 1000, 5);
        ts.set_peer([198, 51, 100, 1].into());
        for _ in 0..2 {
            assert_eq!(ts.login("olive", "wrong wrong wrong", None, false).await.code(), 401);
        }
        assert_eq!(ts.login("olive", PASSWORD, None, false).await.code(), 429);
        assert_eq!(ts.login("olive", PASSWORD, Some(&devs[0]), false).await.code(), 429, "a logged-out device still lifts the limits");
        assert_eq!(ts.login("olive", PASSWORD, Some(&devs[1]), false).await.code(), 200, "over-block: another device stopped working");
    }
    // A password change keeps the device making it and revokes the rest.
    {
        let w = world();
        let ts = &w.ts;
        let mut devs = vec![];
        let mut sessions = vec![];
        for i in 0..3 {
            ts.set_peer([192, 0, 2, 20 + i].into());
            let r = ts.login("olive", PASSWORD, None, true).await;
            sessions.push(r.json["token"].as_str().unwrap().to_string());
            devs.push(dev_cookie(ts, &r));
        }
        let r = ts.patch("/api/v1/me/profile", Cred::Bearer(&sessions[0]), &json!({"password": NEW_PASSWORD, "current_password": PASSWORD})).await;
        assert_eq!(r.code(), 200);
        assert!(device_live(ts, &devs[0]), "over-block: the device making the change was revoked");
        assert!(!device_live(ts, &devs[1]) && !device_live(ts, &devs[2]), "a device from before the password change survives");
        // Revoking a device by id.
        let l = ts.get("/api/v1/me/devices", Cred::Bearer(&sessions[0])).await;
        let did = l.json["devices"][0]["id"].as_str().unwrap().to_string();
        assert_eq!(ts.delete(&format!("/api/v1/me/devices/{did}"), Cred::Bearer(&sessions[0])).await.code(), 204);
        assert!(!device_live(ts, &devs[0]));
        assert_eq!(ts.delete(&format!("/api/v1/me/devices/{did}"), Cred::Bearer(&sessions[0])).await.code(), 404);
        // Another person can't revoke it (and can't tell it from missing).
        let r = ts.login("max", PASSWORD, None, true).await;
        let l = ts.get("/api/v1/me/devices", b(&w.member)).await;
        let mid = l.json["devices"][0]["id"].as_str().unwrap().to_string();
        assert_eq!(ts.delete(&format!("/api/v1/me/devices/{mid}"), Cred::Bearer(&sessions[0])).await.code(), 404);
        assert!(device_live(ts, &dev_cookie(ts, &r)));
    }
}

// ---- Rule 9 ----

#[tokio::test]
async fn ts_TestInvAuthNIP98SignInURLBinding() {
    let w = world();
    let ts = &w.ts;
    let k = &w.owner.keys;
    let url = format!("{PUBLIC_URL}/api/v1/auth/nostr/verify");
    let now = ts.state.clock.unix();
    let verify = |ev: nostr::Event| async move {
        let body = json!({"event": serde_json::from_str::<Value>(&nostr::JsonUtil::as_json(&ev)).unwrap(), "bearer": true});
        ts.send_public("POST", "/api/v1/auth/nostr/verify", &body, None).await
    };
    let mut cases = vec![];
    for (what, u, m, dt) in [
        ("another host", "https://evil.example/api/v1/auth/nostr/verify", "POST", 0),
        ("http instead of https", "http://test.example/api/v1/auth/nostr/verify", "POST", 0),
        ("another path", "https://test.example/api/v1/auth/login", "POST", 0),
        ("a query string", "https://test.example/api/v1/auth/nostr/verify?x=1", "POST", 0),
        ("another method", url.as_str(), "GET", 0),
        ("too old", url.as_str(), "POST", -61),
        ("from the future", url.as_str(), "POST", 61),
    ] {
        let c = ts.challenge("sign_in", Cred::None).await;
        cases.push((what, ts.nip98_with(k, m, u, None, Some(&c), now + dt)));
    }
    cases.push(("no challenge", ts.nip98_with(k, "POST", &url, None, None, now)));
    cases.push(("a made-up challenge", ts.nip98_with(k, "POST", &url, None, Some("abcdef"), now)));
    let su = ts.challenge("step_up", b(&w.owner)).await;
    cases.push(("a step-up challenge", ts.nip98_with(k, "POST", &url, None, Some(&su), now)));
    let n = cases.len();
    for (what, ev) in cases {
        let r = verify(ev).await;
        assert_eq!(r.code(), 401, "sign-in with {what} answered {}", r.code());
        assert!(r.json.get("token").is_none());
    }
    // A tampered signature.
    let c = ts.challenge("sign_in", Cred::None).await;
    let ev = ts.nip98_with(k, "POST", &url, None, Some(&c), now);
    let mut j: Value = serde_json::from_str(&nostr::JsonUtil::as_json(&ev)).unwrap();
    j["created_at"] = json!(now - 1);
    let r = ts.send_public("POST", "/api/v1/auth/nostr/verify", &json!({"event": j}), None).await;
    assert_eq!(r.code(), 401, "a tampered event signed in");
    // The right event works once.
    let c = ts.challenge("sign_in", Cred::None).await;
    let ev = ts.nip98_with(k, "POST", &url, None, Some(&c), now);
    assert_eq!(verify(ev.clone()).await.code(), 200);
    assert_eq!(verify(ev).await.code(), 401, "a sign-in challenge worked twice");
    // A challenge expires after a minute.
    let c = ts.challenge("sign_in", Cred::None).await;
    ts.advance(61);
    let ev = ts.nip98_with(k, "POST", &url, None, Some(&c), ts.state.clock.unix());
    assert_eq!(verify(ev).await.code(), 401);
    // An unknown key with no invitation gets no account.
    let stranger = nostr::Keys::generate();
    let r = ts.sign_in(&stranger).await;
    assert_eq!(r.code(), 403);
    assert_eq!(ts.count("SELECT count(*) FROM users"), 5);
    assert!(n >= 10);
}

#[tokio::test]
async fn ts_TestInvAuthNIP98RequestAuth() {
    let w = world();
    let ts = &w.ts;
    ts.advance(10);
    let k = &w.owner.keys;
    let now = ts.state.clock.unix();
    let path = "/api/v1/households/home/notes";
    let url = format!("{PUBLIC_URL}{path}");
    let body = json!({"title": "signed"}).to_string();
    let bb = body.as_bytes();
    let post = |h: String| {
        let body = body.clone();
        async move { ts.send_with("POST", path, &[("authorization", &h), ("content-type", "application/json")], Some(body.as_bytes())).await }
    };
    for (what, ev) in [
        ("another host", ts.nip98_event(k, "POST", "https://evil.example/api/v1/households/home/notes", Some(bb), now)),
        ("another path", ts.nip98_event(k, "POST", &format!("{PUBLIC_URL}/api/v1/households/away/notes"), Some(bb), now)),
        ("another method", ts.nip98_event(k, "PUT", &url, Some(bb), now)),
        ("another body", ts.nip98_event(k, "POST", &url, Some(b"{\"title\":\"other\"}"), now)),
        ("too old", ts.nip98_event(k, "POST", &url, Some(bb), now - 61)),
        ("from the future", ts.nip98_event(k, "POST", &url, Some(bb), now + 61)),
        ("signed before the server started", ts.nip98_event(k, "POST", &url, Some(bb), ts.state.started_unix - 1)),
        ("an unknown key", ts.nip98_event(&nostr::Keys::generate(), "POST", &url, Some(bb), now)),
    ] {
        let r = post(TestServer::nip98_header(&ev)).await;
        assert_eq!(r.code(), 401, "a per-request signature with {what} answered {}", r.code());
    }
    assert_eq!(ts.count("SELECT count(*) FROM notes"), 0);
    let ev = ts.nip98_event(k, "POST", &url, Some(bb), now);
    let r = post(TestServer::nip98_header(&ev)).await;
    assert_eq!(r.code(), 201, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(post(TestServer::nip98_header(&ev)).await.code(), 401, "a replayed signature worked");
    assert_eq!(ts.count("SELECT count(*) FROM notes"), 1);
    // A GET without a body hash is fine; the query string is part of the URL.
    let ev = ts.nip98_event(k, "GET", &format!("{PUBLIC_URL}/api/v1/households/home/notes?limit=5"), None, now);
    let r = ts.send_with("GET", "/api/v1/households/home/notes?limit=5", &[("authorization", &TestServer::nip98_header(&ev))], None).await;
    assert_eq!(r.code(), 200);
    let ev = ts.nip98_event(k, "GET", &format!("{PUBLIC_URL}/api/v1/households/home/notes"), None, now);
    let r = ts.send_with("GET", "/api/v1/households/home/notes?limit=5", &[("authorization", &TestServer::nip98_header(&ev))], None).await;
    assert_eq!(r.code(), 401, "a signature without the query string was accepted");
    // A disabled account's key stops working.
    ts.sql(|c| c.execute("UPDATE users SET status = 'disabled' WHERE id = ?1", [&w.owner.id]).unwrap());
    let ev = ts.nip98_event(k, "GET", &format!("{PUBLIC_URL}/api/v1/households"), None, now);
    assert_eq!(ts.send_with("GET", "/api/v1/households", &[("authorization", &TestServer::nip98_header(&ev))], None).await.code(), 401);
}

// ---- Rule 11 ----

#[tokio::test]
async fn ts_TestInvAuthCookieWritesRequireOriginAndJSON() {
    let w = world();
    let ts = &w.ts;
    let ck = format!("{}={}", ts.state.cfg.session_cookie(), w.owner.session);
    let body = json!({"title": "cookie write"}).to_string();
    let path = "/api/v1/households/home/notes";
    let mut n = 0;
    for (what, headers) in [
        ("no Origin", vec![("cookie", ck.as_str()), ("content-type", "application/json")]),
        ("a foreign Origin", vec![("cookie", ck.as_str()), ("content-type", "application/json"), ("origin", "https://evil.example")]),
        ("a sibling Origin", vec![("cookie", ck.as_str()), ("content-type", "application/json"), ("origin", "https://test.example.evil.example")]),
        ("an http Origin", vec![("cookie", ck.as_str()), ("content-type", "application/json"), ("origin", "http://test.example")]),
        ("Origin null", vec![("cookie", ck.as_str()), ("content-type", "application/json"), ("origin", "null")]),
        ("text/plain", vec![("cookie", ck.as_str()), ("content-type", "text/plain"), ("origin", ORIGIN)]),
        ("a form", vec![("cookie", ck.as_str()), ("content-type", "application/x-www-form-urlencoded"), ("origin", ORIGIN)]),
        ("multipart", vec![("cookie", ck.as_str()), ("content-type", "multipart/form-data; boundary=x"), ("origin", ORIGIN)]),
        ("no content type", vec![("cookie", ck.as_str()), ("origin", ORIGIN)]),
    ] {
        for m in ["POST"] {
            let r = ts.send_with(m, path, &headers, Some(body.as_bytes())).await;
            assert_eq!(r.code(), 403, "a cookie write with {what} answered {}", r.code());
            n += 1;
        }
    }
    // A cookie PATCH and DELETE are writes too.
    let note = note(ts, &w.owner, "home", "n", "household").await;
    let p = format!("/api/v1/households/home/notes/{}", id(&note));
    assert_eq!(ts.send_with("PATCH", &p, &[("cookie", &ck), ("content-type", "application/json"), ("origin", "https://evil.example")], Some(b"{\"expected_version\":1,\"title\":\"x\"}")).await.code(), 403);
    assert_eq!(ts.send_with("DELETE", &p, &[("cookie", &ck), ("origin", "https://evil.example")], None).await.code(), 403);
    assert_eq!(ts.count("SELECT count(*) FROM notes WHERE deleted_utc IS NULL AND title = 'n'"), 1);
    assert_eq!(ts.count("SELECT count(*) FROM notes"), 1);
    // Done right it works; a cross-site cookie read is fine; a bearer needs no Origin.
    let r = ts.send_with("POST", path, &[("cookie", &ck), ("content-type", "application/json; charset=utf-8"), ("origin", ORIGIN)], Some(body.as_bytes())).await;
    assert_eq!(r.code(), 201);
    assert_eq!(ts.get(path, Cred::CookieCrossSite(&w.owner.session)).await.code(), 200);
    assert_eq!(ts.post(path, b(&w.owner), &json!({"title": "bearer"})).await.code(), 201);
    assert!(n >= 9);
}

#[tokio::test]
async fn ts_TestInvAuthLoginAndSignInRejectCrossSite() {
    let w = world();
    let ts = &w.ts;
    ts.state.limiter.set_password_limits(3, 3, 3);
    let login = json!({"username": "olive", "password": PASSWORD, "bearer": true}).to_string();
    let c = ts.challenge("sign_in", Cred::None).await;
    let ev = ts.nip98_with(&w.owner.keys, "POST", &format!("{PUBLIC_URL}/api/v1/auth/nostr/verify"), None, Some(&c), ts.state.clock.unix());
    let verify = json!({"event": serde_json::from_str::<Value>(&nostr::JsonUtil::as_json(&ev)).unwrap(), "bearer": true}).to_string();
    for (path, body) in [("/api/v1/auth/login", &login), ("/api/v1/auth/nostr/verify", &verify), ("/api/v1/invitations/accept", &"{\"token\":\"x\",\"username\":\"zed\",\"display_name\":\"Z\",\"password\":\"a long password here\"}".to_string())] {
        for (what, headers) in [
            ("a foreign Origin", vec![("content-type", "application/json"), ("origin", "https://evil.example")]),
            ("no Origin", vec![("content-type", "application/json")]),
            ("text/plain", vec![("content-type", "text/plain"), ("origin", ORIGIN)]),
            ("a form", vec![("content-type", "application/x-www-form-urlencoded"), ("origin", ORIGIN)]),
        ] {
            let r = ts.send_with("POST", path, &headers, Some(body.as_bytes())).await;
            assert_eq!(r.code(), 403, "{path} with {what} answered {}", r.code());
            assert!(r.cookie(&ts.state.cfg.session_cookie()).is_none());
        }
    }
    // None of those spent a password attempt or the challenge.
    let r = ts.send_with("POST", "/api/v1/auth/nostr/verify", &[("content-type", "application/json"), ("origin", ORIGIN)], Some(verify.as_bytes())).await;
    assert_eq!(r.code(), 200, "the refused cross-site attempts spent the challenge");
    for _ in 0..3 {
        assert_eq!(ts.login("olive", PASSWORD, None, false).await.code(), 200, "the refused cross-site logins spent attempts");
    }
}

#[tokio::test]
async fn ts_TestInvAuthSessionCookieAttributes() {
    let w = world();
    let ts = &w.ts;
    let r = ts.login("olive", PASSWORD, None, true).await;
    let all: Vec<String> = r.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_string()).collect();
    let session = all.iter().find(|c| c.starts_with(&format!("{}=", ts.state.cfg.session_cookie()))).expect("session cookie");
    let device = all.iter().find(|c| c.starts_with(&format!("{}=", ts.state.cfg.device_cookie()))).expect("device cookie");
    for (name, c) in [("session", session), ("device", device)] {
        let l = c.to_ascii_lowercase();
        assert!(l.contains("httponly"), "{name} cookie not HttpOnly: {c}");
        assert!(l.contains("secure"), "{name} cookie not Secure: {c}");
        assert!(l.contains("samesite=lax") || l.contains("samesite=strict"), "{name} cookie SameSite: {c}");
        assert!(l.contains("max-age="), "{name} cookie has no lifetime: {c}");
        assert!(!l.contains("domain="), "{name} cookie names a domain: {c}");
    }
    assert!(session.contains("Path=/;") || session.ends_with("Path=/"), "{session}");
    assert!(device.contains("Path=/api/v1/auth"), "the device cookie goes beyond the auth routes: {device}");
    // Without bearer: true the body carries no token.
    let r = ts.send_public("POST", "/api/v1/auth/login", &json!({"username": "olive", "password": PASSWORD}), None).await;
    assert_eq!(r.code(), 200);
    assert!(r.json.get("token").is_none());
}

#[tokio::test]
async fn ts_TestInvAuthLogoutAndExpiry() {
    let w = world();
    let ts = &w.ts;
    let sname = ts.state.cfg.session_cookie();
    let r = ts.login("olive", PASSWORD, None, false).await;
    let s = r.cookie(&sname).unwrap();
    assert!(ts.works(&s).await);
    let ck = format!("{sname}={s}");
    let r = ts.send_with("POST", "/api/v1/auth/logout", &[("cookie", &ck), ("origin", ORIGIN)], None).await;
    assert_eq!(r.code(), 200);
    assert!(!ts.works(&s).await, "the session survives logout");
    // Logout with a revoked, expired or made-up cookie still answers 200 and clears it.
    for dead in [s.as_str(), "not-a-session"] {
        let ck = format!("{sname}={dead}");
        let r = ts.send_with("POST", "/api/v1/auth/logout", &[("cookie", &ck), ("origin", ORIGIN)], None).await;
        assert_eq!(r.code(), 200, "logout with a dead cookie");
        assert!(r.headers.get_all("set-cookie").iter().any(|c| c.to_str().unwrap().starts_with(&format!("{sname}=;"))));
    }
    // A cross-site logout is refused (no forced sign-out).
    let other = ts.login("olive", PASSWORD, None, false).await.cookie(&sname).unwrap();
    let ck = format!("{sname}={other}");
    assert_eq!(ts.send_with("POST", "/api/v1/auth/logout", &[("cookie", &ck), ("origin", "https://evil.example")], None).await.code(), 403);
    assert!(ts.works(&other).await);
    // Logout never touches a bearer-only token.
    let (_, api) = ts.mint(&w.owner, "api", &["read"], &["*"], &["household"]);
    assert_eq!(ts.send_with("POST", "/api/v1/auth/logout", &[("authorization", &format!("Bearer {api}")), ("origin", ORIGIN)], None).await.code(), 200);
    assert!(ts.works(&api).await);
    // An idle session expires after 30 days; use slides it.
    let idle = ts.login("olive", PASSWORD, None, false).await.cookie(&sname).unwrap();
    let used = ts.login("olive", PASSWORD, None, false).await.cookie(&sname).unwrap();
    for _ in 0..4 {
        ts.advance(8 * 86400);
        assert!(ts.works(&used).await, "a session used every 8 days expired");
    }
    assert!(!ts.works(&idle).await, "a session idle for 32 days still works");
    assert!(ts.works(&used).await, "a session used every 8 days expired");
}
