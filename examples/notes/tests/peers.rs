//! Keys between apps: the `peer` scope opens only the routes an app keeps for other apps, and
//! `ask_peer` uses the asking person's own key, never another's (B §5, §6).

mod common;
use common::*;
use homebrew_server::interop::{ask_peer, PeerError};
use homebrew_server::routes::{Access, Scope};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Another app: answers by bearer key and remembers which keys and paths it was asked with.
async fn peer() -> (u16, Arc<Mutex<Vec<(String, String)>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<(String, String)>>> = Default::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let mut buf = vec![0u8; 16384];
            let n = c.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
            let key = req.lines().find_map(|l| l.to_lowercase().starts_with("authorization: bearer ").then(|| l[22..].trim().to_string())).unwrap_or_default();
            if key == "stuck" {
                // Accepted, and never answered.
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    drop(c);
                });
                continue;
            }
            let (status, body) = match key.as_str() {
                "olives" => ("200 OK", r#"{"for":"olive"}"#),
                "maxs" => ("200 OK", r#"{"for":"max"}"#),
                "broken" => ("200 OK", "not json"),
                "failing" => ("500 Oops", "{}"),
                _ => ("401 Unauthorized", "{}"),
            };
            s2.lock().unwrap().push((key, path));
            let _ = c.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
        }
    });
    (port, seen)
}

#[tokio::test]
async fn a_person_is_answered_with_their_own_key_only() {
    let (port, seen) = peer().await;
    let ts = TestServer::with_config(notes::app(), |c| {
        c.peers.insert("other".into(), format!("http://127.0.0.1:{port}/"));
        c.outbound_allow = vec!["127.0.0.1".into()];
    });
    let (olive, max) = (ts.person("olive", false), ts.person("max", false));
    let ask = |who: String, app: &'static str| {
        let st = ts.state.clone();
        async move { ask_peer(&st, &who, app, "/api/v1/things?q=a%20b").await }
    };

    assert_eq!(ask(olive.id.clone(), "other").await, Err(PeerError::NotConnected));
    assert!(seen.lock().unwrap().is_empty(), "asked without a key");

    let give = |key: &'static str| json!({"app": "other", "token": key});
    assert_eq!(ts.post("/api/v1/me/peer-tokens", b(&olive), &give("olives")).await.code(), 201);
    // Olive's key never answers for Max.
    assert_eq!(ask(max.id.clone(), "other").await, Err(PeerError::NotConnected));
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(ts.post("/api/v1/me/peer-tokens", b(&max), &give("maxs")).await.code(), 201);
    assert_eq!(ask(olive.id.clone(), "other").await, Ok(json!({"for": "olive"})));
    assert_eq!(ask(max.id.clone(), "other").await, Ok(json!({"for": "max"})));
    assert_eq!(seen.lock().unwrap()[0], ("olives".to_string(), "/api/v1/things?q=a%20b".to_string()));

    // An app this server wasn't told about, whatever key there is.
    assert_eq!(ask(olive.id.clone(), "nowhere").await, Err(PeerError::NotConnected));
    for (key, want) in [("revoked", PeerError::Refused), ("broken", PeerError::Unavailable), ("stuck", PeerError::Unavailable), ("failing", PeerError::Unavailable)] {
        assert_eq!(ts.post("/api/v1/me/peer-tokens", b(&olive), &give(key)).await.code(), 201);
        let t = std::time::Instant::now();
        assert_eq!(ask(olive.id.clone(), "other").await, Err(want), "{key}");
        assert!(t.elapsed().as_secs() < 8, "{key} held the page for {:?}", t.elapsed());
    }

    // The list names the apps within reach and never a key. Removing one ends it.
    let r = ts.get("/api/v1/me/peer-tokens", b(&olive)).await;
    assert_eq!(r.json["peers"], json!(["other"]));
    assert_eq!(r.json["peer_tokens"].as_array().unwrap().len(), 1);
    assert!(!String::from_utf8_lossy(&r.body).contains("failing"));
    let id = r.json["peer_tokens"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(ts.delete(&format!("/api/v1/me/peer-tokens/{id}"), b(&max)).await.code(), 404);
    assert_eq!(ts.delete(&format!("/api/v1/me/peer-tokens/{id}"), b(&olive)).await.code(), 204);
    assert_eq!(ask(olive.id.clone(), "other").await, Err(PeerError::NotConnected));
}

#[tokio::test]
async fn a_peer_key_opens_only_the_routes_kept_for_other_apps() {
    let mut app = notes::app();
    let own = app.routes.take();
    app.routes = Some(Arc::new(move |t| {
        if let Some(f) = &own {
            f(t);
        }
        t.add(axum::http::Method::GET, "/for-peers", Access::Token(Scope::Peer), || async { "ok" });
    }));
    let w = world_with(app);
    let ts = &w.ts;
    let (_, key) = ts.mint(&w.owner, "peer_app", &["peer"], &["*"], &["private", "household"]);
    let r = ts.post("/api/v1/auth/tokens", b(&w.owner), &json!({"kind": "peer_app", "label": "other app", "scopes": ["peer"], "allowed_visibilities": ["private", "household"]})).await;
    assert_eq!(r.code(), 201, "{}", r.json);
    let mut refused = 0;
    for e in &ts.routes {
        let Access::Token(scope) = e.access else { continue };
        let path = homebrew_server::testkit::fill(&e.path, &[]);
        let path = path.replace("{slug}", "home");
        let r = ts.send(e.method.as_str(), &path, Cred::Bearer(&key), (e.method != axum::http::Method::GET).then_some(&json!({}))).await;
        if scope == Scope::Peer {
            assert_eq!(r.code(), 200, "{path}");
        } else {
            assert_eq!(r.code(), 403, "a peer key reached {} {path}", e.method);
            refused += 1;
        }
    }
    assert!(refused >= 15, "only {refused} routes tried");
    // Nobody else holds the scope: not a person, not an agent, and no other kind can be given it.
    let (_, read) = ts.mint(&w.owner, "peer_app", &["read"], &["*"], &["household"]);
    for c in [b(&w.owner), Cred::Bearer(&read)] {
        assert_eq!(ts.get("/api/v1/for-peers", c).await.code(), 403);
    }
    for kind in ["api", "mcp"] {
        let r = ts.post("/api/v1/auth/tokens", b(&w.owner), &json!({"kind": kind, "label": "x", "scopes": ["peer"]})).await;
        assert_eq!(r.code(), 400, "{kind}");
    }
}
