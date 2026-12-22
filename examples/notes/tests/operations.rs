//! Fields and record types an app opts into: decimals that keep every digit, types only its own
//! operations write, and a check before a restore. A type that asks for none of it is unchanged.
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::auth::Caller;
use homebrew_server::error::{ApiError, ApiResult};
use homebrew_server::records::{self, Created, Field, Kind, Record, RecordHooks, WriteCtx, Write};
use homebrew_server::testkit::openapi_doc;
use homebrew_server::App;
use rusqlite::Transaction;

/// The notes app with `change` made to one of its types.
fn changed(name: &str, change: impl FnOnce(records::RecordType) -> records::RecordType) -> App {
    let mut a = notes::app();
    let i = a.records.iter().position(|r| r.name == name).unwrap();
    let rt = a.records.remove(i);
    a.records.insert(i, change(rt));
    a
}
fn notes_path(rid: &str) -> String {
    format!("/api/v1/households/home/notes/{rid}")
}

// ---- Decimals ----

#[tokio::test]
async fn TestInvDecimalKeepsEveryDigit() {
    // A note's body stands in for an amount: any TEXT column holds one.
    let w = world_with(changed("note", |mut rt| {
        let f = rt.fields.iter_mut().find(|f| f.name == "body").unwrap();
        *f = Field::new("body", Kind::Decimal { max_decimals: 20 });
        rt
    }));
    let ts = &w.ts;
    let long = "123456789012345.12345678901234567890";
    for good in ["0", "-0.5", "43210.123456789012345", "0.10", "007.5", long] {
        let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "n", "body": good})).await;
        assert_eq!(n["body"], json!(good));
        let again = ts.get(&notes_path(&id(&n)), b(&w.owner)).await;
        assert_eq!(again.json["body"], json!(good));
        let sql = format!("SELECT count(*) FROM notes WHERE id = '{}' AND typeof(body) = 'text' AND body = '{good}'", id(&n));
        assert_eq!(ts.count(&sql), 1, "{good} is stored as sent");
    }
    let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "n", "body": "1"})).await;
    let before = ts.count("SELECT count(*) FROM notes");
    let bad = [
        json!(1.5), json!(2), json!(""), json!("-"), json!("1."), json!(".5"), json!("+1"), json!("1e3"), json!("1,5"), json!(" 1"), json!("NaN"),
        json!("1234567890123456"), json!("0.123456789012345678901"), json!(true), json!(["1"]),
    ];
    for v in &bad {
        let r = ts.post("/api/v1/households/home/notes", b(&w.owner), &json!({"title": "n", "body": v})).await;
        assert_eq!((r.code(), &r.json["error"]), (400, &json!("validation error: body")), "create with {v}");
        let r = ts.patch(&notes_path(&id(&n)), b(&w.owner), &json!({"expected_version": 1, "body": v})).await;
        assert_eq!((r.code(), &r.json["error"]), (400, &json!("validation error: body")), "edit to {v}");
    }
    assert_eq!(ts.count("SELECT count(*) FROM notes"), before, "nothing was written");
    let r = ts.patch(&notes_path(&id(&n)), b(&w.owner), &json!({"expected_version": 1, "body": long})).await;
    assert_eq!((r.code(), &r.json["body"]), (200, &json!(long)));
}

#[test]
fn TestInvDecimalNeverHoldsMoreThanThirtyPlaces() {
    let places = |n: usize| format!("0.{}", "1".repeat(n));
    assert!(records::valid_decimal(&places(30), 200) && !records::valid_decimal(&places(31), 200));
    assert!(records::valid_decimal("5", 0) && !records::valid_decimal("5.0", 0));
    // Money is as it was: eight places.
    assert!(records::valid_money(&places(8)) && !records::valid_money(&places(9)));
}

// ---- Types only operations write ----

const ALL: &[Write] = &[Write::Create, Write::Edit, Write::Delete];

fn routes_of(ts: &TestServer, plural: &str) -> Vec<String> {
    let base = format!("/api/v1/households/{{slug}}/{plural}");
    let mut v: Vec<String> = ts
        .routes
        .iter()
        .filter_map(|e| Some((e.method.clone(), e.path.strip_prefix(&base)?.to_string())))
        .filter(|(_, rest)| matches!(rest.as_str(), "" | "/{id}" | "/{id}/restore"))
        .map(|(m, rest)| format!("{m} {rest}"))
        .collect();
    v.sort();
    v
}

async fn caller(ts: &TestServer, p: &Person) -> Caller {
    let uid = p.id.clone();
    ts.state.db.read(move |tx| -> ApiResult<Option<Caller>> { Ok(homebrew_server::backup::person_caller(tx, &uid)?) }).await.unwrap().unwrap()
}

/// What an app's own operation does: any of the writes, in one transaction.
async fn operate<T: Send + 'static>(
    ts: &TestServer,
    p: &Person,
    f: impl FnOnce(&Transaction<'_>, &homebrew_server::server::State, &Caller, &homebrew_server::accounts::Household) -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    let (st, who) = (ts.state.clone(), caller(ts, p).await);
    ts.state
        .db
        .write(move |tx| -> ApiResult<T> {
            let h = homebrew_server::accounts::household_tx(tx, &who, "home")?;
            f(tx, &st, &who, &h)
        })
        .await
}

#[tokio::test]
async fn TestInvOnlyOperationsClosesRoutesAndDrafts() {
    let w = world_with(changed("note", |rt| rt.only_operations(ALL)));
    let ts = &w.ts;
    assert_eq!(routes_of(ts, "notes"), ["GET ", "GET /{id}"], "only reads are served");
    assert_eq!(routes_of(ts, "items").len(), 6, "another type keeps all of its routes");
    let doc = openapi_doc(&notes::app(), &ts.routes, |_, _| String::new());
    assert!(doc["paths"]["/api/v1/households/{slug}/notes"]["get"].is_object());
    assert!(doc["paths"]["/api/v1/households/{slug}/notes"]["post"].is_null());

    // App code can still create one.
    let rec: Record = operate(ts, &w.owner, |tx, s, who, h| {
        let body = json!({"title": "made by an operation", "visibility": "household"}).as_object().unwrap().clone();
        match records::create(tx, s, who, h, s.app.record("note").unwrap(), body)? {
            Created::New(r) | Created::Existing(r) => Ok(r),
        }
    })
    .await
    .unwrap();
    let one = notes_path(&rec.id);
    let read = ts.get(&one, b(&w.member)).await;
    assert_eq!((read.code(), &read.json["title"]), (200, &json!("made by an operation")));
    let (_, api) = ts.mint(&w.owner, "api", &["read", "draft", "write"], &["*"], &["private", "household"]);
    for cred in [b(&w.owner), Cred::Bearer(&api)] {
        assert_eq!(ts.post("/api/v1/households/home/notes", cred, &json!({"title": "x"})).await.code(), 405);
        assert_eq!(ts.patch(&one, cred, &json!({"expected_version": 1, "title": "x"})).await.code(), 405);
        assert_eq!(ts.delete(&one, cred).await.code(), 405);
        assert_eq!(ts.delete(&format!("{one}?hard=true"), cred).await.code(), 405);
        assert_eq!(ts.post(&format!("{one}/restore"), cred, &json!({})).await.code(), 404);
        for body in [
            json!({"record_type": "note", "content": {"title": "x"}}),
            json!({"record_type": "note", "target_id": rec.id, "content": {"title": "x"}}),
        ] {
            let r = ts.post("/api/v1/households/home/drafts", cred, &body).await;
            assert_eq!((r.code(), &r.json["error"]), (400, &json!("validation error: record_type")), "{body}");
        }
    }
    assert_eq!(ts.count("SELECT count(*) FROM drafts"), 0);
    assert_eq!(ts.count("SELECT count(*) FROM notes WHERE version = 1 AND deleted_utc IS NULL"), 1, "nothing changed it");

    // And edit, delete and restore it.
    let rid = rec.id.clone();
    let version = operate(ts, &w.owner, move |tx, s, who, h| {
        let rt = s.app.record("note").unwrap();
        let r = records::edit(tx, s, who, h, rt, &rec, json!({"title": "y"}).as_object().unwrap().clone(), 1)?;
        records::soft_delete(tx, s, who, h, rt, &r)?;
        let gone = records::load(tx, rt, &rid)?.unwrap();
        assert!(gone.deleted_utc.is_some());
        Ok(records::restore(tx, s, who, h, rt, &gone)?.version)
    })
    .await
    .unwrap();
    assert_eq!(version, 2);
    assert_eq!(ts.get(&one, b(&w.member)).await.json["title"], json!("y"));
}

#[tokio::test]
async fn TestInvOnlyOperationsClosesOneWriteAtATime() {
    let every = ["DELETE /{id}", "GET ", "GET /{id}", "PATCH /{id}", "POST ", "POST /{id}/restore"];
    let drafts = |target: &str| {
        [json!({"record_type": "note", "content": {"title": "d"}}), json!({"record_type": "note", "target_id": target, "content": {"title": "d"}})]
    };
    for (closed, gone, draft_codes) in [
        (vec![], vec![], [201, 201]),
        (vec![Write::Create], vec!["POST "], [400, 201]),
        (vec![Write::Edit], vec!["PATCH /{id}"], [201, 400]),
        (vec![Write::Delete], vec!["DELETE /{id}", "POST /{id}/restore"], [201, 201]),
    ] {
        let c = closed.clone();
        let w = world_with(changed("note", move |rt| rt.only_operations(&c)));
        let want: Vec<&str> = every.iter().copied().filter(|r| !gone.contains(r)).collect();
        assert_eq!(routes_of(&w.ts, "notes"), want, "{closed:?}");
        let rec: String = operate(&w.ts, &w.owner, |tx, s, who, h| {
            match records::create(tx, s, who, h, s.app.record("note").unwrap(), json!({"title": "n"}).as_object().unwrap().clone())? {
                Created::New(r) | Created::Existing(r) => Ok(r.id),
            }
        })
        .await
        .unwrap();
        for (body, code) in drafts(&rec).iter().zip(draft_codes) {
            assert_eq!(w.ts.post("/api/v1/households/home/drafts", b(&w.owner), body).await.code(), code, "{closed:?} {body}");
        }
    }
}

/// A draft made before the app closed the type can't be approved or changed, only thrown away.
#[tokio::test]
async fn TestInvOldDraftOfAClosedTypeIsRefused() {
    let w = world();
    let n = note(&w.ts, &w.owner, "home", "n", "household").await;
    let mut ids = vec![];
    for body in [
        json!({"record_type": "note", "content": {"title": "new"}}),
        json!({"record_type": "note", "target_id": id(&n), "content": {"title": "changed"}}),
    ] {
        let r = w.ts.post("/api/v1/households/home/drafts", b(&w.owner), &body).await;
        assert_eq!(r.code(), 201);
        ids.push(id(&r.json));
    }
    let owner = w.owner;
    let ts = w.ts.restart(changed("note", |rt| rt.only_operations(ALL))).unwrap_or_else(|(e, _)| panic!("{e}"));
    for d in &ids {
        let p = format!("/api/v1/households/home/drafts/{d}");
        let r = ts.post(&format!("{p}/done"), b(&owner), &json!({})).await;
        assert_eq!((r.code(), &r.json["error"]), (400, &json!("validation error: record_type")));
        let r = ts.send("PUT", &p, b(&owner), Some(&json!({"content": {"title": "z"}}))).await;
        assert_eq!(r.code(), 400);
    }
    assert_eq!(ts.count("SELECT count(*) FROM drafts"), 2, "a refused draft is kept");
    assert_eq!(ts.count("SELECT count(*) FROM notes WHERE title = 'n' AND version = 1"), 1);
    assert_eq!(ts.count("SELECT count(*) FROM notes"), 1);
    for d in &ids {
        assert_eq!(ts.delete(&format!("/api/v1/households/home/drafts/{d}"), b(&owner)).await.code(), 204);
    }
}

// ---- Before a restore ----

/// Refuses to bring back anything whose text says so.
struct StaysGone(&'static str);
impl RecordHooks for StaysGone {
    fn before_restore(&self, _tx: &Transaction<'_>, ctx: &WriteCtx<'_>, rec: &Record) -> ApiResult<()> {
        assert!(rec.deleted_utc.is_some());
        assert_eq!(ctx.before.map(|r| &r.id), Some(&rec.id), "each record gets its own call");
        if rec.str(self.0) == Some("stays gone") {
            return Err(ApiError::Conflict);
        }
        Ok(())
    }
}

#[tokio::test]
async fn TestInvRestoreCheckRefusesTheWholeRestore() {
    let mut app = changed("note", |rt| rt.hooks(StaysGone("title")));
    let i = app.records.iter().position(|r| r.name == "item").unwrap();
    let rt = app.records.remove(i).hooks(StaysGone("text"));
    app.records.push(rt);
    let w = world_with(app);
    let ts = &w.ts;
    let gone = "SELECT (SELECT count(*) FROM notes WHERE deleted_utc IS NOT NULL) + (SELECT count(*) FROM items WHERE deleted_utc IS NOT NULL)";
    let seq = "SELECT max(n) FROM (SELECT max(change_seq) n FROM notes UNION ALL SELECT max(change_seq) FROM items)";
    // The record itself, then a child that would come back with its parent.
    for (title, line, code) in [("stays gone", "fine", 409), ("fine", "stays gone", 409), ("fine", "fine", 200)] {
        let n = note(ts, &w.owner, "home", title, "household").await;
        item(ts, &w.owner, "home", &id(&n), "first").await;
        item(ts, &w.owner, "home", &id(&n), line).await;
        let one = notes_path(&id(&n));
        let already = ts.count(gone);
        assert_eq!(ts.delete(&one, b(&w.owner)).await.code(), 204);
        assert_eq!(ts.count(gone), already + 3);
        let at = ts.count(seq);
        let r = ts.post(&format!("{one}/restore"), b(&w.owner), &json!({})).await;
        assert_eq!(r.code(), code, "{title} / {line}");
        if code == 409 {
            assert_eq!((ts.count(gone), ts.count(seq)), (already + 3, at), "a refused restore changes nothing");
        } else {
            assert_eq!(ts.count(gone), already);
        }
    }
}
