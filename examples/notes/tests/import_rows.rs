//! `records::import_rows` (B §4, §15): one run, all or nothing, with the importer's name, the
//! source's times, and no second copy when it runs again.
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::auth::Caller;
use homebrew_server::error::ApiError;
use homebrew_server::records::{import_rows, Created, ImportRow};

const T1: &str = "2024-03-01T05:00:00.000Z";
const T2: &str = "2025-06-02T04:00:00.250Z";

fn new_id() -> String {
    homebrew_server::util::new_id()
}
fn row(rtype: &str, rid: &str, ext: &str, body: Value) -> ImportRow {
    ImportRow { rtype: rtype.into(), id: rid.into(), external_id: ext.into(), created_utc: T1.into(), updated_utc: T2.into(), body: body.as_object().unwrap().clone() }
}
async fn person(ts: &TestServer, p: &Person) -> Caller {
    let uid = p.id.clone();
    ts.state.db.read(move |tx| -> Result<Option<Caller>, ApiError> { Ok(homebrew_server::backup::person_caller(tx, &uid)?) }).await.unwrap().unwrap()
}
/// (new?, id) per row.
async fn run_as(ts: &TestServer, who: Caller, importer: &'static str, slug: &str, rows: Vec<ImportRow>) -> Result<Vec<(bool, String)>, ApiError> {
    let (st, slug) = (ts.state.clone(), slug.to_string());
    ts.state
        .db
        .write(move |tx| -> Result<Vec<(bool, String)>, ApiError> {
            Ok(import_rows(tx, &st, importer, &who, &slug, rows)?
                .into_iter()
                .map(|c| match c {
                    Created::New(r) => (true, r.id),
                    Created::Existing(r) => (false, r.id),
                })
                .collect())
        })
        .await
}
async fn run(ts: &TestServer, p: &Person, rows: Vec<ImportRow>) -> Result<Vec<(bool, String)>, ApiError> {
    run_as(ts, person(ts, p).await, "nostr", "home", rows).await
}
fn total(ts: &TestServer) -> i64 {
    ts.count("SELECT (SELECT count(*) FROM notes) + (SELECT count(*) FROM items) + (SELECT count(*) FROM record_links)")
}

/// Two notes that name each other, with the child listed before its parent.
fn cycle(a: &str, z: &str, i: &str) -> Vec<ImportRow> {
    vec![
        row("item", i, "nostr:e1/item/1", json!({"note_id": a, "text": "line"})),
        row("note", a, "nostr:e1", json!({"title": "a", "visibility": "household", "related_note_id": z, "source_note_id": z, "x_future": [1]})),
        row("note", z, "nostr:e2", json!({"title": "z", "visibility": "household", "related_note_id": a, "links": [{"ref": format!("notes:note:{a}")}]})),
    ]
}

#[tokio::test]
async fn TestInvImportRowsKeepSourceTimesAndProvenance() {
    let w = world();
    let ts = &w.ts;
    let (a, z, i) = (new_id(), new_id(), new_id());
    let got = run(ts, &w.owner, cycle(&a, &z, &i)).await.unwrap();
    assert_eq!(got, vec![(true, i.clone()), (true, a.clone()), (true, z.clone())], "one answer per row, in order");
    let ga = ts.get(&format!("/api/v1/households/home/notes/{a}"), b(&w.member)).await.json;
    for (k, want) in [
        ("created_by", json!("importer:nostr")), ("updated_by", json!("importer:nostr")), ("created_utc", json!(T1)), ("updated_utc", json!(T2)),
        ("version", json!(1)), ("external_id", json!("nostr:e1")), ("owner_user_id", json!(w.owner.id)), ("visibility", json!("household")),
        ("related_note_id", json!(z)), ("source_note_id", json!(z)), ("x_future", json!([1])), ("title", json!("a")),
    ] {
        assert_eq!(ga[k], want, "{k}");
    }
    let gz = ts.get(&format!("/api/v1/households/home/notes/{z}"), b(&w.owner)).await.json;
    assert_eq!((gz["related_note_id"].clone(), gz["links"][0]["ref"].clone()), (json!(a), json!(format!("notes:note:{a}"))));
    let gi = ts.get(&format!("/api/v1/households/home/items/{i}"), b(&w.owner)).await.json;
    assert_eq!((gi["owner_user_id"].clone(), gi["visibility"].clone(), gi["created_by"].clone()), (json!(w.owner.id), json!("household"), json!("importer:nostr")));
    assert_eq!(ts.count("SELECT count(*) FROM notes WHERE creator_user_id = owner_user_id"), 2);
    // The feed carries them.
    let (items, _, _) = ts.feed_all(b(&w.member), "home", 500).await;
    assert_eq!(items.iter().filter(|x| x["created_by"] == "importer:nostr").count(), 3);
}

#[tokio::test]
async fn TestInvImportRowsTwiceCreatesNothingNew() {
    let w = world();
    let ts = &w.ts;
    let (a, z, i) = (new_id(), new_id(), new_id());
    run(ts, &w.owner, cycle(&a, &z, &i)).await.unwrap();
    let r = ts.patch(&format!("/api/v1/households/home/notes/{a}"), b(&w.owner), &json!({"expected_version": 1, "title": "edited since"})).await;
    assert_eq!(r.code(), 200);
    let dump = || ts.sql(|c| {
        let mut st = c.prepare("SELECT id || version || change_seq || title || updated_by FROM notes UNION ALL SELECT id || version || change_seq || text || updated_by FROM items ORDER BY 1").unwrap();
        st.query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap()
    });
    let before = dump();
    // A second run chooses new ids; the rows already here answer, unchanged.
    let (a2, z2, i2) = (new_id(), new_id(), new_id());
    let got = run(ts, &w.owner, cycle(&a2, &z2, &i2)).await.unwrap();
    assert_eq!(got, vec![(false, i.clone()), (false, a.clone()), (false, z.clone())]);
    assert_eq!(dump(), before);
    // A row new to this run that names an already imported one gets the existing row's id.
    let (n3, i3) = (new_id(), new_id());
    let mut rows = cycle(&a2, &z2, &i2);
    rows.push(row("note", &n3, "nostr:e3", json!({"title": "new", "visibility": "household", "related_note_id": a2, "links": [{"ref": format!("notes:note:{z2}")}]})));
    rows.push(row("item", &i3, "nostr:e1/item/2", json!({"note_id": a2, "text": "more"})));
    let got = run(ts, &w.owner, rows).await.unwrap();
    assert_eq!(got.iter().filter(|x| x.0).count(), 2);
    let g = ts.get(&format!("/api/v1/households/home/notes/{n3}"), b(&w.owner)).await.json;
    assert_eq!((g["related_note_id"].clone(), g["links"][0]["ref"].clone()), (json!(a), json!(format!("notes:note:{z}"))));
    assert_eq!(ts.get(&format!("/api/v1/households/home/items/{i3}"), b(&w.owner)).await.json["note_id"], json!(a));
    // Another person's run of the same source is their own import, never a match on the first.
    let (a4, z4, i4) = (new_id(), new_id(), new_id());
    let got = run(ts, &w.member, cycle(&a4, &z4, &i4)).await.unwrap();
    assert!(got.iter().all(|x| x.0), "{got:?}");
}

#[tokio::test]
async fn TestInvImportRowsRefusesBadRowsAndWritesNothing() {
    let w = world();
    let ts = &w.ts;
    let hidden = note(ts, &w.member, "home", "SECRETOTHER", "private").await;
    let before = total(ts);
    let good = || row("note", &new_id(), "nostr:good", json!({"title": "good", "visibility": "household"}));
    let same = new_id();
    let mut bad_time = good();
    bad_time.external_id = "nostr:t".into();
    bad_time.created_utc = "2024-03-01".into();
    let cases: Vec<(&str, Vec<ImportRow>)> = vec![
        ("unknown type", vec![good(), row("nope", &new_id(), "nostr:1", json!({}))]),
        ("missing required field", vec![good(), row("note", &new_id(), "nostr:1", json!({}))]),
        ("bad value", vec![good(), row("note", &new_id(), "nostr:1", json!({"title": "x", "remind_utc": "soon"}))]),
        ("bad visibility", vec![good(), row("note", &new_id(), "nostr:1", json!({"title": "x", "visibility": "public"}))]),
        ("reference to nothing", vec![good(), row("note", &new_id(), "nostr:1", json!({"title": "x", "related_note_id": new_id()}))]),
        ("reference to a hidden record", vec![good(), row("note", &new_id(), "nostr:1", json!({"title": "x", "source_note_id": id(&hidden)}))]),
        ("shared naming private", vec![row("note", &same, "nostr:p", json!({"title": "p", "visibility": "private"})), row("note", &new_id(), "nostr:1", json!({"title": "x", "visibility": "household", "related_note_id": same}))]),
        ("child of nothing", vec![good(), row("item", &new_id(), "nostr:1", json!({"note_id": new_id(), "text": "x"}))]),
        ("malformed external_id", vec![good(), row("note", &new_id(), "nocolon", json!({"title": "x"}))]),
        ("external_id twice", vec![good(), good()]),
        ("id twice", vec![row("note", &same, "nostr:1", json!({"title": "x"})), row("note", &same, "nostr:2", json!({"title": "x"}))]),
        ("malformed id", vec![good(), row("note", "7", "nostr:1", json!({"title": "x"}))]),
        ("id already used", vec![good(), row("note", &id(&hidden), "nostr:1", json!({"title": "x"}))]),
        ("malformed time", vec![good(), bad_time]),
    ];
    for (what, rows) in cases {
        let r = run(ts, &w.owner, rows).await;
        assert!(matches!(r, Err(ApiError::Validation(_) | ApiError::Conflict)), "{what}: {r:?}");
        assert_eq!(total(ts), before, "{what} left rows behind");
    }
    for name in ["", "No Caps", "a:b", "x\n"] {
        let r = run_as(ts, person(ts, &w.owner).await, name, "home", vec![good()]).await;
        assert!(matches!(r, Err(ApiError::Validation(_))), "importer {name:?}: {r:?}");
    }
    // A reader can't import, someone outside the household finds nothing, and a token never can.
    assert!(matches!(run(ts, &w.reader, vec![good()]).await, Err(ApiError::Forbidden)));
    assert!(matches!(run(ts, &w.stranger, vec![good()]).await, Err(ApiError::NotFound)));
    let mut token = person(ts, &w.owner).await;
    token.kind = homebrew_server::auth::CallerKind::Api;
    assert!(matches!(run_as(ts, token, "nostr", "home", vec![good()]).await, Err(ApiError::Forbidden)));
    assert_eq!(total(ts), before);
}
