//! BACKEND §16 rule 3, import IDs never cross owners and never reveal a hidden record, and rule 4,
//! unknown fields survive. Ported from TimeStamp's `inv_priv_extid_test.go`, `inv_priv_r4_test.go`
//! and `TestInvStoreUnknownFieldsSurviveRewrites`.
#![allow(non_snake_case)]

mod common;
use common::*;

const SECRET: &str = "SECRETEXT";

async fn create_with(ts: &TestServer, cred: Cred<'_>, slug: &str, ext: &str) -> homebrew_server::testkit::Resp {
    ts.post(&format!("/api/v1/households/{slug}/notes"), cred, &json!({"title": "probe", "visibility": "household", "external_id": ext})).await
}

async fn via_draft(ts: &TestServer, cred: Cred<'_>, slug: &str, ext: &str) -> homebrew_server::testkit::Resp {
    let d = ts.post(&format!("/api/v1/households/{slug}/drafts"), cred, &json!({"record_type": "note", "content": {"title": "probe", "visibility": "household", "external_id": ext}})).await;
    if d.code() != 201 {
        return d;
    }
    ts.post(&format!("/api/v1/households/{slug}/drafts/{}/done", id(&d.json)), cred, &json!({})).await
}

/// A response with its ids, times and the import ID itself replaced, for comparison.
fn normalize(r: &homebrew_server::testkit::Resp, ext: &str) -> (u16, String) {
    let mut v = r.json.clone();
    if let Some(o) = v.as_object_mut() {
        for k in ["id", "ref", "created_utc", "updated_utc"] {
            if o.contains_key(k) {
                o.insert(k.into(), json!("_"));
            }
        }
        if o.get("external_id").and_then(Value::as_str) == Some(ext) {
            o.insert("external_id".into(), json!("_"));
        }
    }
    (r.code(), v.to_string())
}

fn live_with(ts: &TestServer, owner: &Person, ext: &str) -> i64 {
    ts.sql(|c| c.query_row("SELECT count(*) FROM notes WHERE owner_user_id = ?1 AND external_id = ?2 AND deleted_utc IS NULL", [&owner.id, ext], |r| r.get(0)).unwrap())
}

#[tokio::test]
async fn ts_TestInvPrivExternalIDNoCrossOwnerLeakOrOracle() {
    let w = world();
    let ts = &w.ts;
    let (_, fam_tok) = ts.mint(&w.owner, "api", &["read", "draft", "write"], &["*"], &["household"]);
    let priv_ext = "dayone:entry:private";
    let fam_ext = "dayone:entry:household";
    let privn = ts.create(b(&w.owner), "home", "notes", json!({"title": format!("{SECRET} private"), "visibility": "private", "external_id": priv_ext})).await;
    let famn = ts.create(b(&w.owner), "home", "notes", json!({"title": format!("{SECRET} household"), "visibility": "household", "external_id": fam_ext})).await;
    let mut fresh = 0;
    let mut n = 0;
    // Another owner's identical import ID is never a match and never an oracle.
    for (who, cred, slug) in [("member", b(&w.member), "home"), ("reader", b(&w.reader), "home"), ("stranger in another household", b(&w.stranger), "away")] {
        for ext in [priv_ext, fam_ext] {
            for path in ["create", "draft"] {
                fresh += 1;
                let fake = format!("probe:fresh:{fresh}");
                let (a, z) = if path == "create" {
                    (create_with(ts, cred, slug, ext).await, create_with(ts, cred, slug, &fake).await)
                } else {
                    (via_draft(ts, cred, slug, ext).await, via_draft(ts, cred, slug, &fake).await)
                };
                assert_eq!(normalize(&a, ext), normalize(&z, &fake), "{who} {path} with the owner's {ext} vs a fresh import ID");
                let body = String::from_utf8_lossy(&a.body);
                assert!(!body.contains(SECRET) && !body.contains(&id(&privn)) && !body.contains(&id(&famn)), "{who} {path} received the owner's note: {body}");
                n += 1;
            }
        }
    }
    assert_eq!(live_with(ts, &w.owner, priv_ext), 1);
    assert_eq!(live_with(ts, &w.owner, fam_ext), 1);

    // The owner's own narrower token: a content-free 409, identical each time, and no new row.
    let mut bodies = vec![];
    for path in ["create", "draft"] {
        let r = if path == "create" { create_with(ts, Cred::Bearer(&fam_tok), "home", priv_ext).await } else { via_draft(ts, Cred::Bearer(&fam_tok), "home", priv_ext).await };
        assert_eq!((r.code(), r.json.clone()), (409, json!({"error": "conflict"})), "{path}: owner's household-only token reusing a private import ID");
        bodies.push(r.body.clone());
        assert_eq!(live_with(ts, &w.owner, priv_ext), 1);
        // A narrower token that can see the record gets it back.
        let r = if path == "create" { create_with(ts, Cred::Bearer(&fam_tok), "home", fam_ext).await } else { via_draft(ts, Cred::Bearer(&fam_tok), "home", fam_ext).await };
        assert_eq!((r.code(), r.json["id"].clone()), (200, famn["id"].clone()), "{path}: a visible import ID returns the existing record");
        assert_eq!(live_with(ts, &w.owner, fam_ext), 1);
        n += 2;
    }
    assert_eq!(bodies[0], bodies[1]);
    // The owner retrying with a session gets the existing record, unchanged, whatever it asks for.
    let r = ts.post("/api/v1/households/home/notes", b(&w.owner), &json!({"title": "changed?", "visibility": "household", "external_id": priv_ext})).await;
    assert_eq!(r.code(), 200);
    assert_eq!(r.json["id"], privn["id"]);
    assert_eq!(r.json["visibility"], "private");
    assert_eq!(r.json["version"], 1);
    // Malformed import IDs are refused.
    for bad in ["nocolon", ":x", "x:", "a b:c", &format!("x:{}", "y".repeat(300))] {
        assert_eq!(create_with(ts, b(&w.owner), "home", bad).await.code(), 400, "{bad}");
    }
    assert!(n >= 16);
}

#[tokio::test]
async fn ts_TestInvPrivR4NarrowingNeverCollidesOnImportIDs() {
    let w = world();
    let ts = &w.ts;
    for (via, ext) in [("PATCH", "imp:narrow-patch"), ("draft", "imp:narrow-draft")] {
        let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "t", "visibility": "household", "external_id": ext})).await;
        if via == "PATCH" {
            let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&n)), b(&w.owner), &json!({"expected_version": 1, "visibility": "private"})).await;
            assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
        } else {
            let d = ts.post("/api/v1/households/home/drafts", b(&w.owner), &json!({"record_type": "note", "target_id": id(&n), "content": {"visibility": "private"}})).await;
            assert_eq!(d.code(), 201, "{}", String::from_utf8_lossy(&d.body));
            let r = ts.post(&format!("/api/v1/households/home/drafts/{}/done", id(&d.json)), b(&w.owner), &json!({})).await;
            assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
        }
        // A second import of the same ID returns the narrowed record; nothing collides.
        let r = create_with(ts, b(&w.owner), "home", ext).await;
        assert_eq!((r.code(), r.json["id"].clone(), r.json["visibility"].clone()), (200, n["id"].clone(), json!("private")), "{via}");
        assert_eq!(live_with(ts, &w.owner, ext), 1);
        // And the member never sees it again.
        let g = ts.get(&format!("/api/v1/households/home/notes/{}", id(&n)), b(&w.member)).await;
        assert_eq!(g.code(), 404);
    }
}

#[tokio::test]
async fn ts_TestInvPrivR4ImporterRetryAfterNarrowing() {
    let w = world();
    let ts = &w.ts;
    let (_, importer) = ts.mint(&w.owner, "api", &["read", "write"], &["*"], &["household"]);
    let ext = "dayone:42";
    let first = create_with(ts, Cred::Bearer(&importer), "home", ext).await;
    assert_eq!(first.code(), 201);
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&first.json)), b(&w.owner), &json!({"expected_version": 1, "visibility": "private"})).await;
    assert_eq!(r.code(), 200);
    // The importer retries: a content-free 409, never a second, republished record.
    for _ in 0..3 {
        let r = create_with(ts, Cred::Bearer(&importer), "home", ext).await;
        assert_eq!((r.code(), r.json.clone()), (409, json!({"error": "conflict"})));
    }
    // The owner's session gets the existing record back.
    let r = create_with(ts, b(&w.owner), "home", ext).await;
    assert_eq!((r.code(), r.json["id"].clone()), (200, first.json["id"].clone()));
    assert_eq!(live_with(ts, &w.owner, ext), 1);
    assert_eq!(ts.count("SELECT count(*) FROM notes WHERE visibility = 'household'"), 0);
    // After a soft delete the ID is free again (the old record stays in the trash).
    assert_eq!(ts.delete(&format!("/api/v1/households/home/notes/{}", id(&first.json)), b(&w.owner)).await.code(), 204);
    let r = create_with(ts, b(&w.owner), "home", ext).await;
    assert_eq!(r.code(), 201);
    // Restoring the old one would collide: refused, nothing changes.
    let r = ts.post(&format!("/api/v1/households/home/notes/{}/restore", id(&first.json)), b(&w.owner), &json!({})).await;
    assert_eq!(r.code(), 409, "{}", String::from_utf8_lossy(&r.body));
}

#[tokio::test]
async fn ts_TestInvStoreUnknownFieldsSurviveRewrites() {
    let w = world();
    let ts = &w.ts;
    let future = json!({"keep": ["me", 1, {"deep": true}]});
    let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "t", "visibility": "household", "x_future": future, "x_plain": "text"})).await;
    assert_eq!(n["x_future"], future);
    assert_eq!(n["extensions"]["x_future"], future);
    // A field planted in the database row by a newer version survives too.
    ts.sql(|c| c.execute("UPDATE notes SET extensions_json = json_set(extensions_json, '$.x_db', json('{\"from\":\"db\"}')) WHERE id = ?1", [id(&n)]).unwrap());
    let i = item(ts, &w.owner, "home", &id(&n), "child").await;
    ts.sql(|c| c.execute("UPDATE items SET extensions_json = '{\"x_child\":42}' WHERE id = ?1", [id(&i)]).unwrap());
    // Every kind of rewrite: edit, link change, narrow, widen, soft delete and restore, draft approval.
    let np = format!("/api/v1/households/home/notes/{}", id(&n));
    let mut v = 1;
    for body in [json!({"title": "t2"}), json!({"links": [{"ref": "fiatlife:budget:1"}]}), json!({"visibility": "private"}), json!({"visibility": "household"}), json!({"x_plain": "changed"})] {
        let mut b2 = body.clone();
        b2["expected_version"] = json!(v);
        let r = ts.patch(&np, b(&w.owner), &b2).await;
        assert_eq!(r.code(), 200, "{body}: {}", String::from_utf8_lossy(&r.body));
        v = ver(&r.json);
    }
    assert_eq!(ts.delete(&np, b(&w.owner)).await.code(), 204);
    assert_eq!(ts.post(&format!("{np}/restore"), b(&w.owner), &json!({})).await.code(), 200);
    let d = ts.post("/api/v1/households/home/drafts", b(&w.owner), &json!({"record_type": "note", "target_id": id(&n), "content": {"title": "t3"}})).await;
    assert_eq!(ts.post(&format!("/api/v1/households/home/drafts/{}/done", id(&d.json)), b(&w.owner), &json!({})).await.code(), 200);
    let r = ts.patch(&format!("/api/v1/households/home/items/{}", id(&i)), b(&w.member), &json!({"expected_version": ver(&ts.get(&format!("/api/v1/households/home/items/{}", id(&i)), b(&w.member)).await.json), "done": true})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json["x_child"], 42);

    let g = ts.get(&np, b(&w.member)).await;
    assert_eq!(g.json["x_future"], future);
    assert_eq!(g.json["x_db"], json!({"from": "db"}));
    assert_eq!(g.json["x_plain"], "changed");
    assert_eq!(g.json["title"], "t3");
    // Known fields always win over an unknown key of the same name.
    let r = ts.post("/api/v1/households/home/notes", b(&w.owner), &json!({"title": "real", "extensions": {"title": "fake"}})).await;
    assert_eq!(r.json["title"], "real");
    // The feed and the export carry them too.
    let (items, _, _) = ts.feed_all(b(&w.member), "home", 500).await;
    assert!(items.iter().any(|it| it["x_future"] == future));
    let out = homebrew_server::testkit::TempDir::new("export");
    let dest = out.path().join("x");
    homebrew_server::backup::export(&ts.state, &w.owner.username, &dest).await.unwrap();
    let text = std::fs::read_to_string(dest.join("export.json")).unwrap();
    assert!(text.contains("x_future") && text.contains("x_db") && text.contains("x_child"));
}
