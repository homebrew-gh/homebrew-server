#![allow(dead_code)]
//! Fixtures shared by the notes tests.

pub use homebrew_server::testkit::{Cred, Person, TestServer};
pub use serde_json::{json, Value};

/// A household `home` with an owner, a contributor and a reader, a second household `away` with
/// its own owner, and a server admin who is in neither.
pub struct World {
    pub ts: TestServer,
    pub home: String,
    pub away: String,
    pub owner: Person,
    pub member: Person,
    pub reader: Person,
    pub stranger: Person,
    pub admin: Person,
}

pub fn world() -> World {
    world_with(notes::app())
}

/// The same world on an app the test changed first.
pub fn world_with(app: homebrew_server::App) -> World {
    let ts = TestServer::new(app);
    let owner = ts.person("olive", false);
    let member = ts.person("max", false);
    let reader = ts.person("rita", false);
    let stranger = ts.person("sam", false);
    let admin = ts.person("ada", true);
    let home = ts.household("home", &owner);
    ts.join(&home, &member, "contributor");
    ts.join(&home, &reader, "reader");
    let away = ts.household("away", &stranger);
    World { ts, home, away, owner, member, reader, stranger, admin }
}

pub fn b(p: &Person) -> Cred<'_> {
    Cred::Bearer(&p.session)
}

/// A note in `slug`, created by `p`.
pub async fn note(ts: &TestServer, p: &Person, slug: &str, title: &str, vis: &str) -> Value {
    ts.create(b(p), slug, "notes", json!({"title": title, "visibility": vis})).await
}

pub async fn item(ts: &TestServer, p: &Person, slug: &str, note_id: &str, text: &str) -> Value {
    ts.create(b(p), slug, "items", json!({"note_id": note_id, "text": text})).await
}

pub fn id(v: &Value) -> String {
    v["id"].as_str().expect("id").to_string()
}

pub fn rref(v: &Value) -> String {
    v["ref"].as_str().expect("ref").to_string()
}

/// Every page of a list route.
pub async fn list_all(ts: &TestServer, cred: Cred<'_>, slug: &str, plural: &str, query: &str) -> Vec<Value> {
    let mut out = vec![];
    let mut cursor: Option<String> = None;
    loop {
        let mut p = format!("/api/v1/households/{slug}/{plural}?limit=200{query}");
        if let Some(c) = &cursor {
            p.push_str(&format!("&cursor={c}"));
        }
        let r = ts.get(&p, cred).await;
        assert_eq!(r.code(), 200, "list {plural}: {}", String::from_utf8_lossy(&r.body));
        out.extend(r.json[plural.replace('-', "_")].as_array().cloned().unwrap_or_default());
        match r.json["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_string()),
            None => break,
        }
    }
    out
}

/// ref → record for everything `cred` can list now (archived included).
pub async fn listing(ts: &TestServer, cred: Cred<'_>, slug: &str) -> std::collections::BTreeMap<String, Value> {
    let mut m = std::collections::BTreeMap::new();
    for plural in ["notes", "items"] {
        for r in list_all(ts, cred, slug, plural, "&include_archived=true").await {
            m.insert(rref(&r), r);
        }
    }
    m
}

pub fn ver(v: &Value) -> i64 {
    v["version"].as_i64().expect("version")
}
