//! Types that are private by default or always, larger JSON fields, exact numbers, and answers that
//! depend on who asks. Each is off unless an app asks; the last tests hold the defaults still.
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::auth::Caller;
use homebrew_server::records::{check_tables, ImportRow, Record, RecordHooks, RecordType, JSON_FIELD, JSON_FIELD_MAX};
use homebrew_server::App;
use rusqlite::Transaction;
use serde_json::Map;

fn change(f: impl Fn(RecordType) -> RecordType) -> App {
    let mut a = notes::app();
    a.records = a.records.into_iter().map(|r| if r.name == "note" { f(r) } else { r }).collect();
    a
}

fn bad(field: &str) -> Value {
    json!({"error": format!("validation error: {field}")})
}

const NOTES: &str = "/api/v1/households/home/notes";

// ---- Private by default, and always ----

#[tokio::test]
async fn TestPrivateByDefaultWithSeveralMembers() {
    let w = world_with(change(|r| r.private_by_default()));
    let ts = &w.ts;
    for (cred, who) in [(b(&w.owner), "bearer"), (Cred::Cookie(&w.owner.session), "cookie")] {
        let r = ts.post(NOTES, cred, &json!({"title": "mine"})).await;
        assert_eq!((r.code(), r.json["visibility"].clone()), (201, json!("private")), "{who}: {}", r.json);
        assert_eq!(ts.get(&format!("{NOTES}/{}", id(&r.json)), b(&w.member)).await.code(), 404, "another member can't see it");
    }
    let r = ts.post(NOTES, b(&w.owner), &json!({"title": "null", "visibility": null})).await;
    assert_eq!(r.json["visibility"], json!("private"));
    // A child still takes its parent's.
    let i = item(ts, &w.owner, "home", &id(&r.json), "line").await;
    assert_eq!(i["visibility"], json!("private"));
    // Its owner may share it, from the start or later, and take it back.
    let n = note(ts, &w.owner, "home", "shared", "household").await;
    assert_eq!(n["visibility"], json!("household"));
    let url = format!("{NOTES}/{}", id(&r.json));
    let e = ts.patch(&url, b(&w.owner), &json!({"expected_version": 1, "visibility": "household"})).await;
    assert_eq!((e.code(), e.json["visibility"].clone()), (200, json!("household")));
    // An edit that says nothing about visibility leaves it.
    let e = ts.patch(&url, b(&w.owner), &json!({"expected_version": 2, "title": "t"})).await;
    assert_eq!(e.json["visibility"], json!("household"));
}

#[tokio::test]
async fn TestPrivateByDefaultNeverFallsBackToShared() {
    let w = world_with(change(|r| r.private_by_default()));
    let ts = &w.ts;
    // A key that may only touch shared records is refused, not given a shared one.
    let (_, key) = ts.mint(&w.owner, "api", &["read", "draft", "write"], &["*"], &["household"]);
    let r = ts.post(NOTES, Cred::Bearer(&key), &json!({"title": "x"})).await;
    assert_eq!((r.code(), r.json.clone()), (400, bad("visibility")));
    assert_eq!(ts.count("SELECT count(*) FROM notes"), 0);
    // An approved draft is private too.
    let d = ts.post("/api/v1/households/home/drafts", b(&w.owner), &json!({"record_type": "note", "content": {"title": "d"}})).await;
    assert_eq!(d.code(), 201, "{}", d.json);
    let r = ts.post(&format!("/api/v1/households/home/drafts/{}/done", id(&d.json)), b(&w.owner), &json!({})).await;
    assert!(r.code() < 300, "{}", r.json);
    assert_eq!(ts.count("SELECT count(*) FROM notes WHERE visibility = 'private'"), 1);
    assert_eq!(ts.count("SELECT count(*) FROM notes WHERE visibility = 'household'"), 0);
}

#[tokio::test]
async fn TestAlwaysPrivateTypes() {
    let w = world_with(change(|r| r.always_private()));
    let ts = &w.ts;
    let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "x"})).await;
    assert_eq!(n["visibility"], json!("private"));
    let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "x", "visibility": "private"})).await;
    let r = ts.post(NOTES, b(&w.owner), &json!({"title": "y", "visibility": "household"})).await;
    assert_eq!((r.code(), r.json.clone()), (400, bad("visibility")));
    let url = format!("{NOTES}/{}", id(&n));
    let r = ts.patch(&url, b(&w.owner), &json!({"expected_version": 1, "visibility": "household"})).await;
    assert_eq!((r.code(), r.json.clone()), (400, bad("visibility")));
    assert_eq!(ts.get(&url, b(&w.owner)).await.json["version"], json!(1), "nothing was written");
    // A draft can't get round it.
    for body in [
        json!({"record_type": "note", "content": {"title": "d", "visibility": "household"}}),
        json!({"record_type": "note", "target_id": id(&n), "content": {"visibility": "household"}}),
    ] {
        let d = ts.post("/api/v1/households/home/drafts", b(&w.owner), &body).await;
        if d.code() == 201 {
            let r = ts.post(&format!("/api/v1/households/home/drafts/{}/done", id(&d.json)), b(&w.owner), &json!({})).await;
            assert_eq!(r.code(), 400, "{}", r.json);
        } else {
            assert_eq!(d.code(), 400, "{}", d.json);
        }
    }
    assert_eq!(ts.count("SELECT count(*) FROM notes WHERE visibility = 'household'"), 0);
}

#[tokio::test]
async fn TestImportsFollowThePrivateRules() {
    let go = |always: bool, vis: Option<&'static str>| async move {
        let w = world_with(change(move |r| if always { r.always_private() } else { r.private_by_default() }));
        let ts = &w.ts;
        let person = homebrew_server::auth::token_caller(&ts.state, &w.owner.session, None).await.unwrap();
        let mut body = Map::new();
        body.insert("title".into(), json!("t"));
        if let Some(v) = vis {
            body.insert("visibility".into(), json!(v));
        }
        let now = ts.state.now();
        let row = ImportRow { rtype: "note".into(), id: homebrew_server::util::new_id(), external_id: "old:1".into(), created_utc: now.clone(), updated_utc: now, body };
        let st = ts.state.clone();
        let r = ts
            .state
            .db
            .write(move |tx| homebrew_server::records::import_rows(tx, &st, "test", &person, "home", vec![row]).map(|v| v.len()))
            .await;
        (r.is_ok(), ts.count("SELECT count(*) FROM notes WHERE visibility = 'private'"), ts.count("SELECT count(*) FROM notes"))
    };
    assert_eq!(go(false, None).await, (true, 1, 1));
    assert_eq!(go(false, Some("household")).await, (true, 0, 1));
    assert_eq!(go(true, None).await, (true, 1, 1));
    assert_eq!(go(true, Some("household")).await, (false, 0, 0));
}

/// Settings that contradict each other, or that would do nothing, stop the server from starting.
#[tokio::test]
async fn TestContradictoryTypesDoNotStart() {
    let ts = TestServer::new(notes::app());
    let check = |f: &dyn Fn(RecordType) -> RecordType| {
        let types: Vec<RecordType> = notes::app().records.into_iter().map(f).collect();
        ts.sql(|c| {
            let tx = c.unchecked_transaction().unwrap();
            check_tables(&tx, &types)
        })
    };
    let on = |name: &'static str, g: fn(RecordType) -> RecordType| move |r: RecordType| if r.name == name { g(r) } else { r };
    assert!(check(&|r| r).is_ok());
    assert!(check(&on("note", |r| r.always_private())).is_ok());
    assert!(check(&on("note", |r| r.always_private().always_shared())).is_err());
    assert!(check(&on("note", |r| r.private_by_default().always_shared())).is_err());
    // A child takes its parent's visibility, so the setting belongs on the parent.
    assert!(check(&on("item", |r| r.always_private())).is_err());
    assert!(check(&on("item", |r| r.private_by_default())).is_err());
    fn limit(r: RecordType, field: &str, n: usize) -> RecordType {
        let mut r = r;
        r.fields = r.fields.into_iter().map(|f| if f.name == field { f.max_json(n) } else { f }).collect();
        r
    }
    assert!(check(&on("note", |r| limit(r, "tags", JSON_FIELD_MAX))).is_ok());
    assert!(check(&on("note", |r| limit(r, "tags", JSON_FIELD_MAX + 1))).is_err());
    assert!(check(&on("note", |r| limit(r, "title", JSON_FIELD_MAX))).is_err(), "only JSON fields have this limit");
}

// ---- Larger JSON fields ----

/// A list whose JSON is exactly `n` bytes.
fn list_of(n: usize) -> Value {
    json!(["x".repeat(n - 4)])
}

fn roomy(n: usize) -> App {
    change(move |mut r| {
        r.fields = r.fields.into_iter().map(|f| if f.name == "tags" { f.max_json(n) } else { f }).collect();
        r
    })
}

#[tokio::test]
async fn TestAJsonFieldMayAskForMore() {
    let w = world_with(roomy(JSON_FIELD_MAX));
    let ts = &w.ts;
    let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "big", "tags": list_of(JSON_FIELD_MAX)})).await;
    let url = format!("{NOTES}/{}", id(&n));
    let got = ts.get(&url, b(&w.owner)).await;
    assert_eq!(got.json["tags"], list_of(JSON_FIELD_MAX));
    let r = ts.patch(&url, b(&w.owner), &json!({"expected_version": 1, "tags": list_of(JSON_FIELD_MAX - 1)})).await;
    assert_eq!(r.code(), 200);
    let r = ts.patch(&url, b(&w.owner), &json!({"expected_version": 2, "tags": list_of(JSON_FIELD_MAX + 1)})).await;
    assert_eq!((r.code(), r.json.clone()), (400, bad("tags")));
    // A draft of such a type may be as large as the record it stands for.
    let d = json!({"record_type": "note", "content": {"title": "big", "tags": list_of(JSON_FIELD_MAX)}});
    let r = ts.post("/api/v1/households/home/drafts", b(&w.owner), &d).await;
    assert_eq!(r.code(), 201, "{:?}", r.status);
    let url = format!("/api/v1/households/home/drafts/{}", id(&r.json));
    let r = ts.send("PUT", &url, b(&w.owner), Some(&json!({"content": d["content"]}))).await;
    assert_eq!(r.code(), 200);
    let r = ts.post(&format!("{url}/done"), b(&w.owner), &json!({})).await;
    assert!(r.code() < 300, "{:?}", r.status);
    assert_eq!(ts.count("SELECT count(*) FROM notes"), 2);
}

// ---- Exact numbers ----

/// 20,000 numbers of every size come back with the digits they were sent with, from an ordinary
/// field and from one the server doesn't know.
#[tokio::test]
async fn TestNumbersKeepTheirLastDigit() {
    let w = world_with(roomy(JSON_FIELD_MAX));
    let ts = &w.ts;
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut texts = vec![];
    while texts.len() < 20_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        // Half are any double, half are the size of a weight or a distance.
        let f = if x & 1 == 0 { f64::from_bits(x) } else { (x >> 11) as f64 / (1u64 << 53) as f64 * 50_000.0 };
        if f.is_finite() {
            texts.push(serde_json::to_string(&f).unwrap());
        }
    }
    let list = format!("[{}]", texts.join(","));
    let body = format!(r#"{{"title":"n","tags":{list},"unknown":{list}}}"#);
    let r = ts.send_bytes("POST", NOTES, b(&w.owner), Some(body.as_bytes()), Some("application/json")).await;
    assert_eq!(r.code(), 201, "{:?}", r.status);
    let id = std::str::from_utf8(&r.body).unwrap().split("\"id\":\"").nth(1).unwrap()[..36].to_string();
    let r = ts.get(&format!("{NOTES}/{id}"), b(&w.owner)).await;
    let text = std::str::from_utf8(&r.body).unwrap();
    for key in ["tags", "unknown"] {
        let back = text.split(&format!("\"{key}\":[")).nth(1).unwrap().split(']').next().unwrap();
        let changed = back.split(',').zip(&texts).filter(|(a, b)| a != b).count();
        assert_eq!((back.split(',').count(), changed), (20_000, 0), "{key}: numbers that came back different");
    }
}

// ---- Answers that depend on who asks ----

struct Parts;
impl RecordHooks for Parts {
    fn read_extras_for(&self, _tx: &Transaction<'_>, caller: &Caller, rec: &Record, out: &mut Map<String, Value>) -> rusqlite::Result<()> {
        if caller.user_id != rec.owner_user_id {
            out.remove("body");
        }
        if !caller.via_cookie && caller.is_person() && caller.user_id == rec.owner_user_id {
            out.insert("not_for_browsers".into(), json!(true));
        }
        Ok(())
    }
}

#[tokio::test]
async fn TestAnAnswerMayDependOnWhoAsks() {
    let w = world_with(change(|r| r.hooks(Parts)));
    let ts = &w.ts;
    let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "t", "body": "PART", "visibility": "household"})).await;
    let nid = id(&n);
    let (_, key) = ts.mint(&w.owner, "api", &["read"], &["*"], &["household", "private"]);
    // (who, sees the body, gets the part browsers don't)
    let callers = [
        ("owner's phone", b(&w.owner), true, true),
        ("owner's browser", Cred::Cookie(&w.owner.session), true, false),
        ("owner's key", Cred::Bearer(&key), true, false),
        ("member's phone", b(&w.member), false, false),
        ("member's browser", Cred::Cookie(&w.member.session), false, false),
    ];
    let paths = [
        format!("{NOTES}/{nid}"),
        NOTES.to_string(),
        "/api/v1/households/home/changes".to_string(),
        format!("/api/v1/records/{}", rref(&n)),
    ];
    let mut checked = 0;
    for (who, cred, body, part) in callers {
        for p in &paths {
            let r = ts.get(p, cred).await;
            assert_eq!(r.code(), 200, "{who} {p}");
            let text = String::from_utf8_lossy(&r.body);
            assert!(text.contains(&nid), "{who} {p}: the record is there");
            assert_eq!(text.contains("PART"), body, "{who} {p}: body");
            assert_eq!(text.contains("not_for_browsers"), part, "{who} {p}: the part browsers don't get");
            checked += 1;
        }
    }
    assert_eq!(checked, 20);
    // The answer to a write follows the same rule.
    let r = ts.patch(&format!("{NOTES}/{nid}"), Cred::Cookie(&w.owner.session), &json!({"expected_version": 1, "pinned": true})).await;
    assert_eq!((r.code(), r.json.get("not_for_browsers")), (200, None));
}

/// A cookie beside an `Authorization` header doesn't make the request a browser's, and the other way
/// round a cookie alone always does.
#[tokio::test]
async fn TestCookieAndHeaderTogether() {
    let w = world_with(change(|r| r.hooks(Parts)));
    let ts = &w.ts;
    let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "t"})).await;
    let url = format!("{NOTES}/{}", id(&n));
    let cookie = format!("{}={}", ts.state.cfg.session_cookie(), w.owner.session);
    let bearer = format!("Bearer {}", w.owner.session);
    let both = ts.send_with("GET", &url, &[("cookie", &cookie), ("authorization", &bearer)], None).await;
    assert_eq!(both.json["not_for_browsers"], json!(true));
    let one = ts.send_with("GET", &url, &[("cookie", &cookie)], None).await;
    assert_eq!((one.code(), one.json.get("not_for_browsers")), (200, None));
}

// ---- What apps that ask for none of this get ----

struct Old;
impl RecordHooks for Old {
    fn read_extras(&self, _tx: &Transaction<'_>, _rec: &Record, out: &mut Map<String, Value>) -> rusqlite::Result<()> {
        out.insert("extra".into(), json!("as before"));
        Ok(())
    }
}

#[tokio::test]
async fn TestDefaultsAreWhatTheyWere() {
    let w = world_with(change(|r| r.hooks(Old)));
    let ts = &w.ts;
    // Shared once a household has others, private alone.
    let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "t"})).await;
    assert_eq!((n["visibility"].clone(), n["extra"].clone()), (json!("household"), json!("as before")));
    let a = ts.create(b(&w.stranger), "away", "notes", json!({"title": "t"})).await;
    assert_eq!(a["visibility"], json!("private"));
    // 64 KiB per JSON field, 256 KiB per draft.
    let r = ts.post(NOTES, b(&w.owner), &json!({"title": "t", "tags": list_of(JSON_FIELD)})).await;
    assert_eq!(r.code(), 201);
    let r = ts.post(NOTES, b(&w.owner), &json!({"title": "t", "tags": list_of(JSON_FIELD + 1)})).await;
    assert_eq!((r.code(), r.json.clone()), (400, bad("tags")));
    let d = |n: usize| json!({"record_type": "note", "content": {"body": "x".repeat(n - r#"{"body":""}"#.len())}});
    let r = ts.post("/api/v1/households/home/drafts", b(&w.owner), &d(256 * 1024)).await;
    assert_eq!(r.code(), 201);
    let r = ts.post("/api/v1/households/home/drafts", b(&w.owner), &d(256 * 1024 + 1)).await;
    assert_eq!(r.code(), 413);
}
