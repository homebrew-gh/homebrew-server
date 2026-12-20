//! BACKEND §16 rule 14: every outbound request is checked, after DNS and on every redirect, never
//! goes through an environment proxy, and never echoes what went wrong. Ported from TimeStamp's
//! `inv_p2_outbound_test.go` (`TestInvP2OutIPAllowedTable` is the crate's own unit test).
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::outbound::{Allow, Outbound, DELIVERY_FAILED};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A tiny HTTP server on 127.0.0.1. `answer(path)` gives the whole response. Counts requests.
async fn http(answer: impl Fn(&str) -> String + Send + Sync + 'static) -> (u16, Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let (h2, answer) = (hits.clone(), Arc::new(answer));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let (h2, answer) = (h2.clone(), answer.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).await.unwrap_or(0);
                h2.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let _ = s.write_all(answer(&path).as_bytes()).await;
            });
        }
    });
    (port, hits)
}

fn ok_json() -> String {
    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}".into()
}

fn redirect(to: &str) -> String {
    format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

#[tokio::test]
async fn ts_TestInvP2OutUserClientBlocksLoopback() {
    let (port, hits) = http(|_| ok_json()).await;
    let o = Outbound::new(Allow::default());
    // Even with the address on the admin list, a URL a person typed never reaches it.
    o.allow_host_for_test("127.0.0.1");
    o.allow_host_for_test("localhost");
    for url in [
        format!("http://127.0.0.1:{port}/hook"),
        format!("http://localhost:{port}/hook"),
        format!("http://[::ffff:127.0.0.1]:{port}/hook"),
        format!("http://2130706433:{port}/hook"),
        format!("http://0x7f.1:{port}/hook"),
        format!("http://127.1:{port}/hook"),
    ] {
        assert_eq!(o.post_json_user(&url, &json!({}), &[]).await, Err(DELIVERY_FAILED), "{url}");
        assert_eq!(o.get_bytes(true, &url, 1024).await, Err(DELIVERY_FAILED), "{url}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "a person's URL reached a local address");
    // Schemes other than http(s) never go anywhere.
    for url in ["file:///etc/passwd", "ftp://example.com/x", "gopher://example.com/", "data:text/plain,hi", "javascript:alert(1)"] {
        assert_eq!(o.get_bytes(true, url, 1024).await, Err(DELIVERY_FAILED), "{url}");
        assert_eq!(o.get_bytes(false, url, 1024).await, Err(DELIVERY_FAILED), "{url}");
    }
}

#[tokio::test]
async fn ts_TestInvP2OutAdminClientAllowlist() {
    let (port, hits) = http(|_| ok_json()).await;
    let o = Outbound::new(Allow::default());
    let url = format!("http://127.0.0.1:{port}/v1/transcribe");
    assert_eq!(o.post_json_admin(&url, &json!({}), None).await, Err(DELIVERY_FAILED), "an admin integration reached a local address that isn't listed");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    o.allow_host_for_test("127.0.0.1/32");
    assert_eq!(o.post_json_admin(&url, &json!({}), Some("tok")).await, Ok(json!({"ok": true})));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // A listed host name allows only that name.
    let o = Outbound::new(Allow::parse(&["localhost".into()]));
    assert!(o.post_json_admin(&format!("http://localhost:{port}/x"), &json!({}), None).await.is_ok());
    assert_eq!(o.post_json_admin(&format!("http://127.0.0.1:{port}/x"), &json!({}), None).await, Err(DELIVERY_FAILED));
    // The config's allow list reaches the server's client.
    let ts = TestServer::with_config(notes::app(), |c| c.outbound_allow = vec!["127.0.0.0/8".into()]);
    assert!(ts.state.outbound.post_json_admin(&url, &json!({}), None).await.is_ok());
    let ts = TestServer::new(notes::app());
    assert_eq!(ts.state.outbound.post_json_admin(&url, &json!({}), None).await, Err(DELIVERY_FAILED));
}

#[tokio::test]
async fn ts_TestInvP2OutRedirects() {
    let (target, target_hits) = http(|_| ok_json()).await;
    // A redirect to a blocked address is refused, for the admin client too.
    let (hop, _) = http(move |_| redirect(&format!("http://10.255.255.1:{target}/x"))).await;
    let o = Outbound::new(Allow::default());
    o.allow_host_for_test("127.0.0.1");
    assert_eq!(o.get_bytes(false, &format!("http://127.0.0.1:{hop}/start"), 1024).await, Err(DELIVERY_FAILED));
    // To a non-http scheme: refused.
    let (hop2, _) = http(|_| redirect("file:///etc/passwd")).await;
    assert_eq!(o.get_bytes(false, &format!("http://127.0.0.1:{hop2}/start"), 1024).await, Err(DELIVERY_FAILED));
    // Five hops are followed, a sixth is not.
    let chain = move |n: usize| {
        move |path: &str| {
            let i: usize = path.trim_start_matches('/').parse().unwrap_or(0);
            if i >= n {
                ok_json()
            } else {
                redirect(&format!("/{}", i + 1))
            }
        }
    };
    let (five, _) = http(chain(5)).await;
    assert!(o.get_bytes(false, &format!("http://127.0.0.1:{five}/0"), 1024).await.is_ok(), "five redirects were refused");
    let (six, _) = http(chain(6)).await;
    assert_eq!(o.get_bytes(false, &format!("http://127.0.0.1:{six}/0"), 1024).await, Err(DELIVERY_FAILED), "a sixth redirect was followed");
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    // A body over the cap fails.
    let (big, _) = http(|_| format!("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n{}", "x".repeat(5000))).await;
    assert_eq!(o.get_bytes(false, &format!("http://127.0.0.1:{big}/"), 1024).await, Err(DELIVERY_FAILED));
    assert!(o.get_bytes(false, &format!("http://127.0.0.1:{big}/"), 8192).await.is_ok());
}

#[tokio::test]
async fn ts_TestInvP2OutNoEnvProxy() {
    let (target, target_hits) = http(|_| ok_json()).await;
    let (proxy, proxy_hits) = http(|_| ok_json()).await;
    let p = format!("http://127.0.0.1:{proxy}");
    for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        // SAFETY: this test binary has no other test reading these variables.
        unsafe { std::env::set_var(k, &p) };
    }
    unsafe { std::env::remove_var("NO_PROXY") };
    let o = Outbound::new(Allow::parse(&["127.0.0.1".into()]));
    let r = o.post_json_admin(&format!("http://127.0.0.1:{target}/x"), &json!({}), None).await;
    for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        unsafe { std::env::remove_var(k) };
    }
    assert!(r.is_ok());
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0, "a request went through the environment's proxy");
    assert_eq!(target_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn ts_TestInvP2OutChannelSchemes() {
    let w = world();
    let ts = &w.ts;
    let bad: Vec<(&str, Value)> = vec![
        ("webhook", json!({"url": "file:///etc/passwd"})),
        ("webhook", json!({"url": "ftp://example.com/x"})),
        ("webhook", json!({"url": "javascript:alert(1)"})),
        ("webhook", json!({"url": "gopher://example.com"})),
        ("webhook", json!({"url": "not a url"})),
        ("webhook", json!({"url": format!("https://example.com/{}", "x".repeat(2100))})),
        ("shoutrrr", json!({"url": "generic://example.com/x"})),
        ("shoutrrr", json!({"url": "smtp://user:pass@mail.example:25"})),
        ("shoutrrr", json!({"url": "https://example.com"})),
        ("shoutrrr", json!({"url": "telegram://token@telegram"})),
        ("nostr_dm", json!({"pubkey": w.owner.pubkey(), "relays": ["https://relay.example"]})),
        ("nostr_dm", json!({"pubkey": w.owner.pubkey(), "relays": []})),
        ("nostr_dm", json!({"pubkey": "nope", "relays": ["wss://relay.example"]})),
        ("email", json!({"address": "not-an-address"})),
        ("sms", json!({"number": "+15555550123"})),
    ];
    for (kind, cfg) in &bad {
        let r = ts.post("/api/v1/me/notifications/channels", b(&w.owner), &json!({"kind": kind, "label": "x", "config": cfg})).await;
        assert_eq!(r.code(), 400, "{kind} {cfg} was accepted");
    }
    assert_eq!(ts.count("SELECT count(*) FROM notification_channels"), 0);
    for (kind, cfg) in [
        ("webhook", json!({"url": "https://hooks.example.invalid/x"})),
        ("shoutrrr", json!({"url": "discord://token@123456"})),
        ("shoutrrr", json!({"url": "telegram://123:abc@telegram?chats=42"})),
        ("nostr_dm", json!({"pubkey": w.owner.pubkey(), "relays": ["wss://relay.example.invalid"]})),
        ("email", json!({"address": "olive@mail.example"})),
    ] {
        let r = ts.post("/api/v1/me/notifications/channels", b(&w.owner), &json!({"kind": kind, "label": "x", "config": cfg})).await;
        assert_eq!(r.code(), 201, "{kind} {cfg}: {}", String::from_utf8_lossy(&r.body));
    }
}

#[tokio::test]
async fn ts_TestInvP2OutChannelErrorsDontEcho() {
    let (port, hits) = http(|_| "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 30\r\nConnection: close\r\n\r\nSECRET-UPSTREAM-ERROR-DETAILS!".into()).await;
    let w = world();
    let ts = &w.ts;
    ts.state.outbound.allow_host_for_test("127.0.0.1");
    for url in [format!("http://127.0.0.1:{port}/hook-token-XYZ"), "https://hooks.example.invalid/hook-token-XYZ".to_string(), format!("http://10.0.0.1:{port}/hook-token-XYZ")] {
        let r = ts.post("/api/v1/me/notifications/channels", b(&w.owner), &json!({"kind": "webhook", "label": "x", "config": {"url": url}})).await;
        assert_eq!(r.code(), 201);
        assert_eq!(r.json["test_sent"], false);
        let cid = id(&r.json);
        let t = ts.post(&format!("/api/v1/me/notifications/channels/{cid}/test"), b(&w.owner), &json!({})).await;
        assert_eq!((t.code(), t.json.clone()), (400, json!({"error": DELIVERY_FAILED})), "{url}");
        let l = ts.get("/api/v1/me/notifications/channels", b(&w.owner)).await;
        let text = String::from_utf8_lossy(&l.body).to_string() + &String::from_utf8_lossy(&t.body);
        for leak in ["hook-token-XYZ", "SECRET-UPSTREAM", "127.0.0.1", "10.0.0.1", "dns", "connect", "refused", "500"] {
            assert!(!text.contains(leak), "{url}: an answer shows {leak:?}: {text}");
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "a person's webhook reached a local address");
}
