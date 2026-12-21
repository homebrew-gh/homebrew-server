//! Types a household always shares, and list filters that depend on who is asking.
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::auth::Caller;
use homebrew_server::records::RecordHooks;
use homebrew_server::{ApiResult, State};
use rusqlite::types::Value as SqlValue;

struct Mine;
impl RecordHooks for Mine {
    fn list_filter_for(&self, _s: &State, caller: &Caller, key: &str, value: &str) -> Option<ApiResult<(String, Vec<SqlValue>)>> {
        (key == "whose" && value == "me").then(|| Ok(("r.owner_user_id = ?".into(), vec![SqlValue::Text(caller.user_id.clone())])))
    }
}

fn shared_notes() -> homebrew_server::App {
    let mut a = notes::app();
    a.records = a.records.into_iter().map(|r| if r.name == "note" { r.always_shared().hooks(Mine) } else { r }).collect();
    a
}

#[tokio::test]
async fn TestAlwaysSharedTypes() {
    let w = world_with(shared_notes());
    let ts = &w.ts;
    // Alone in a household the usual default is `private`; an always-shared type stays shared.
    let r = ts.post("/api/v1/households/away/notes", b(&w.stranger), &json!({"title": "alone"})).await;
    assert_eq!((r.code(), r.json["visibility"].clone()), (201, json!("household")), "{}", r.json);
    let mut v = json!({"title": "x", "visibility": "private"});
    let r = ts.post("/api/v1/households/away/notes", b(&w.stranger), &v).await;
    assert_eq!((r.code(), r.json.clone()), (400, json!({"error": "validation error: visibility"})));
    v["visibility"] = json!("household");
    let n = ts.create(b(&w.owner), "home", "notes", v).await;
    let url = format!("/api/v1/households/home/notes/{}", id(&n));
    let r = ts.patch(&url, b(&w.owner), &json!({"expected_version": 1, "visibility": "private"})).await;
    assert_eq!((r.code(), r.json.clone()), (400, json!({"error": "validation error: visibility"})));
    assert_eq!(ts.get(&url, b(&w.member)).await.json["version"], json!(1), "nothing was written");
    // A credential that may only touch private records can't write one.
    let (_, narrow) = ts.mint(&w.owner, "api", &["read", "draft", "write"], &["*"], &["private"]);
    let r = ts.post("/api/v1/households/home/notes", Cred::Bearer(&narrow), &json!({"title": "y"})).await;
    assert_eq!(r.code(), 400, "{}", r.json);
}

#[tokio::test]
async fn TestListFilterKnowsItsCaller() {
    let w = world_with(shared_notes());
    let ts = &w.ts;
    ts.create(b(&w.owner), "home", "notes", json!({"title": "o1"})).await;
    ts.create(b(&w.owner), "home", "notes", json!({"title": "o2"})).await;
    ts.create(b(&w.member), "home", "notes", json!({"title": "m1"})).await;
    for (p, n) in [(&w.owner, 2), (&w.member, 1), (&w.reader, 0)] {
        let r = ts.get("/api/v1/households/home/notes?whose=me", b(p)).await;
        assert_eq!(r.json["notes"].as_array().unwrap().len(), n);
        let r = ts.get("/api/v1/households/home/notes?whose=other", b(p)).await;
        assert_eq!(r.json["notes"].as_array().unwrap().len(), 3, "a value the app doesn't handle is ignored");
    }
}
