//! Private Nostr messages: the relay beside the server is the only local one they may go to, and
//! what it is given is a sealed message only the person can open.

mod common;
use common::*;
use futures_util::{SinkExt, StreamExt};
use nostr::JsonUtil;
use std::sync::{Arc, Mutex};
use tokio_tungstenite::tungstenite::Message;

/// A relay on this computer. It greets as relays with sign-in do, then takes or refuses an event.
async fn relay(takes: bool) -> (String, Arc<Mutex<Vec<String>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", l.local_addr().unwrap());
    let got: Arc<Mutex<Vec<String>>> = Default::default();
    let g = got.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let Ok(mut ws) = tokio_tungstenite::accept_async(c).await else { continue };
            let _ = ws.send(Message::Text(r#"["AUTH","hello"]"#.into())).await;
            if let Some(Ok(m)) = ws.next().await {
                let v: serde_json::Value = serde_json::from_str(m.to_text().unwrap()).unwrap();
                g.lock().unwrap().push(v[1].to_string());
                let _ = ws.send(Message::Text(json!(["OK", v[1]["id"], takes, ""]).to_string().into())).await;
            }
        }
    });
    (url, got)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_reaches_the_servers_own_relay_sealed() {
    let (url, got) = relay(true).await;
    let (other, other_got) = relay(true).await;
    let u = url.clone();
    let ts = TestServer::with_config(notes::app(), move |c| {
        c.nostr_relay = Some(u);
        c.nostr_relay_addresses = vec!["wss://relay.example".into()];
    });
    let olive = ts.person("olive", false);
    let me = nostr::Keys::generate();
    let add = |relay: String| json!({"kind": "nostr_dm", "label": "dm", "config": {"npub": me.public_key().to_hex(), "relays": [relay]}});

    let sender = ts.get("/api/v1/notifications/nostr-sender", b(&olive)).await.json;
    assert_eq!((sender["relay"].as_str(), sender["relay_addresses"][0].as_str()), (Some(url.as_str()), Some("wss://relay.example")));

    let r = ts.post("/api/v1/me/notifications/channels", b(&olive), &add(url)).await;
    assert_eq!((r.code(), r.json["test_sent"].as_bool()), (201, Some(true)));
    let id = r.json["id"].as_str().unwrap().to_string();
    let raw = got.lock().unwrap()[0].clone();
    assert!(!raw.contains("confirmation"), "the relay can read the message");
    let ev = nostr::Event::from_json(&raw).unwrap();
    assert_ne!(ev.pubkey.to_hex(), sender["pubkey"].as_str().unwrap(), "the relay sees who sent it");
    let open = nostr::nips::nip59::UnwrappedGift::from_gift_wrap(&me, &ev).await.unwrap();
    assert_eq!(open.sender.to_hex(), sender["pubkey"].as_str().unwrap());
    let code: String = open.rumor.content.chars().filter(char::is_ascii_digit).collect();
    assert_eq!(ts.post(&format!("/api/v1/me/notifications/channels/{id}/verify"), b(&olive), &json!({"code": code})).await.code(), 200);

    // Any other local relay is refused before it hears anything.
    let r = ts.post("/api/v1/me/notifications/channels", b(&olive), &add(other)).await;
    assert_eq!(r.json["test_sent"].as_bool(), Some(false));
    assert!(other_got.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_is_a_failure() {
    let (url, got) = relay(false).await;
    let u = url.clone();
    let ts = TestServer::with_config(notes::app(), move |c| c.nostr_relay = Some(u));
    let olive = ts.person("olive", false);
    let to = nostr::Keys::generate().public_key().to_hex();
    let r = ts.post("/api/v1/me/notifications/channels", b(&olive), &json!({"kind": "nostr_dm", "label": "dm", "config": {"npub": to, "relays": [url]}})).await;
    assert_eq!(r.json["test_sent"].as_bool(), Some(false));
    assert_eq!(got.lock().unwrap().len(), 1);
}
