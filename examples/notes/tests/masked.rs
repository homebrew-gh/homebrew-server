//! A masked reference: a shared record may name a private one, and whoever can't see the target
//! learns only that there is one.
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::testkit::{apply_feed, TempDir};

const SECRET: &str = "SECRETSOURCE";

fn mask() -> Value {
    json!({"private": true})
}
fn path(v: &Value) -> String {
    format!("/api/v1/households/home/notes/{}", id(v))
}

/// A private note of the owner's, and a household note that names it.
async fn pair(w: &World) -> (Value, Value) {
    let src = note(&w.ts, &w.owner, "home", SECRET, "private").await;
    let n = w.ts.create(b(&w.owner), "home", "notes", json!({"title": "shared", "visibility": "household", "source_note_id": id(&src)})).await;
    (src, n)
}

#[tokio::test]
async fn TestInvMaskedReferenceRevealsNothing() {
    let w = world();
    let ts = &w.ts;
    let (src, n) = pair(&w).await;
    let (sid, nref) = (id(&src), rref(&n));
    assert_eq!(n["source_note_id"], json!(sid), "the owner sees the id");
    let (_, narrow) = ts.mint(&w.owner, "api", &["read", "draft", "write"], &["*"], &["household"]);
    let (_, mcp) = ts.mint(&w.member, "mcp", &["read", "draft"], &["*"], &["household"]);
    let clean = |what: &str, body: &[u8]| {
        let t = String::from_utf8_lossy(body);
        assert!(!t.contains(&sid) && !t.contains(SECRET), "{what} reveals the private target: {t}");
    };
    for (who, cred) in [("member", b(&w.member)), ("reader", b(&w.reader)), ("the owner's household-only token", Cred::Bearer(&narrow)), ("member's mcp token", Cred::Bearer(&mcp))] {
        let g = ts.get(&path(&n), cred).await;
        if g.code() == 200 {
            assert_eq!(g.json["source_note_id"], mask(), "{who}");
            clean(who, &g.body);
        }
        for p in [
            "/api/v1/households/home/notes".to_string(),
            "/api/v1/households/home/changes".into(),
            "/api/v1/households/home/search?q=shared".into(),
            format!("/api/v1/records/{nref}"),
            format!("/api/v1/cards/{nref}"),
            format!("/api/v1/links?ref={nref}"),
        ] {
            let r = ts.get(&p, cred).await;
            clean(&format!("{who} GET {p}"), &r.body);
        }
        // The target itself still answers exactly like a missing one.
        let (a, z) = (ts.get(&path(&src), cred).await, ts.get(&format!("/api/v1/households/home/notes/{}", homebrew_server::util::new_id()), cred).await);
        assert_eq!((a.code(), a.body), (z.code(), z.body), "{who}: hidden target");
        // A filter naming it matches nothing, the same as one naming no record.
        let r = ts.get(&format!("/api/v1/households/home/notes?source_note_id={sid}"), cred).await;
        let f = ts.get(&format!("/api/v1/households/home/notes?source_note_id={}", homebrew_server::util::new_id()), cred).await;
        assert_eq!((r.code(), &r.body), (f.code(), &f.body), "{who}: the filter is an oracle");
    }
    assert_eq!(ts.get(&path(&n), b(&w.member)).await.json["source_note_id"], mask());
    let r = ts.get(&format!("/api/v1/households/home/notes?source_note_id={sid}"), b(&w.owner)).await;
    assert_eq!(r.json["notes"].as_array().unwrap().len(), 1, "the owner can filter by it");
    // Exports.
    for (p, hidden) in [(&w.member, true), (&w.owner, false)] {
        let out = TempDir::new("export");
        let dest = out.path().join("x");
        homebrew_server::backup::export(&ts.state, &p.username, &dest).await.unwrap();
        let t = std::fs::read(dest.join("export.json")).unwrap();
        if hidden {
            clean("the member's export", &t);
        } else {
            assert!(String::from_utf8_lossy(&t).contains(&sid));
        }
    }
    // Deleting the private target tells nobody.
    assert_eq!(ts.delete(&path(&src), b(&w.owner)).await.code(), 204);
    assert_eq!(ts.get(&path(&n), b(&w.member)).await.json["source_note_id"], mask(), "a soft delete unmasked it");
    assert_eq!(ts.get(&path(&n), b(&w.owner)).await.json["source_note_id"], json!(sid));
    assert_eq!(ts.delete(&format!("{}?hard=true", path(&src)), b(&w.owner)).await.code(), 204);
    assert_eq!(ts.get(&path(&n), b(&w.member)).await.json["source_note_id"], Value::Null);
}

#[tokio::test]
async fn TestInvMaskedReferenceOnlyChangedByThoseWhoSeeIt() {
    let w = world();
    let ts = &w.ts;
    let (src, n) = pair(&w).await;
    let mine = note(ts, &w.member, "home", "members own", "private").await;
    let stored = || ts.sql(|c| c.query_row("SELECT source_note_id FROM notes WHERE id = ?1", [id(&n)], |r| r.get::<_, Option<String>>(0)).unwrap());
    // Naming a target the caller can't see answers like a missing record, on create and edit.
    let ghost = homebrew_server::util::new_id();
    let plain = note(ts, &w.member, "home", "plain", "household").await;
    let mut seen = vec![];
    for target in [id(&src), ghost] {
        let c = ts.post("/api/v1/households/home/notes", b(&w.member), &json!({"title": "x", "visibility": "household", "source_note_id": target})).await;
        let e = ts.patch(&path(&plain), b(&w.member), &json!({"expected_version": 1, "source_note_id": target})).await;
        assert_eq!((c.code(), e.code()), (400, 400));
        seen.push((c.body, e.body));
    }
    assert_eq!(seen[0], seen[1]);
    // The mask is not a value to set.
    assert_eq!(ts.post("/api/v1/households/home/notes", b(&w.member), &json!({"title": "x", "source_note_id": mask()})).await.code(), 400);
    // Someone who can't see it can't replace or clear it.
    for v in [Value::Null, json!(id(&mine)), json!(id(&plain)), json!(id(&src))] {
        let r = ts.patch(&path(&n), b(&w.member), &json!({"expected_version": 1, "source_note_id": v})).await;
        assert_eq!((r.code(), r.json.clone()), (400, json!({"error": "validation error: source_note_id"})), "{v}");
        assert_eq!(stored(), Some(id(&src)));
    }
    // They can edit the rest, sending the whole record back as they got it.
    let mut whole = ts.get(&path(&n), b(&w.member)).await.json;
    whole["title"] = json!("renamed");
    whole["expected_version"] = json!(1);
    whole.as_object_mut().unwrap().remove("external_id");
    let r = ts.patch(&path(&n), b(&w.member), &whole).await;
    assert_eq!((r.code(), r.json["title"].clone(), r.json["source_note_id"].clone()), (200, json!("renamed"), mask()), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(stored(), Some(id(&src)));
    // An approved draft follows the same rule.
    let d = ts.post("/api/v1/households/home/drafts", b(&w.member), &json!({"record_type": "note", "target_id": id(&n), "content": {"source_note_id": null}})).await;
    let r = ts.post(&format!("/api/v1/households/home/drafts/{}/done", id(&d.json)), b(&w.member), &json!({})).await;
    assert_eq!(r.code(), 400);
    assert_eq!(stored(), Some(id(&src)));
    // The owner can clear it, and an ordinary reference still refuses a private target.
    let r = ts.patch(&path(&n), b(&w.owner), &json!({"expected_version": 2, "source_note_id": null})).await;
    assert_eq!((r.code(), stored()), (200, None));
    let r = ts.patch(&path(&n), b(&w.owner), &json!({"expected_version": 3, "related_note_id": id(&src)})).await;
    assert_eq!(r.code(), 400);
}

#[tokio::test]
async fn TestInvMaskedReferenceFollowsItsTargetsVisibility() {
    let w = world();
    let ts = &w.ts;
    let src = note(ts, &w.owner, "home", SECRET, "household").await;
    let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "shared", "visibility": "household", "source_note_id": id(&src)})).await;
    let (items, mut cur, _) = ts.feed_all(b(&w.member), "home", 500).await;
    let mut copy = std::collections::BTreeMap::new();
    apply_feed(&mut copy, &items);
    let mut v = 1;
    for (vis, want) in [("private", mask()), ("household", json!(id(&src))), ("private", mask())] {
        let r = ts.patch(&path(&src), b(&w.owner), &json!({"expected_version": v, "visibility": vis})).await;
        assert_eq!(r.code(), 200, "{vis}: a masked reference must not stop its target changing: {}", String::from_utf8_lossy(&r.body));
        v += 1;
        let (items, next, _) = ts.feed_from(b(&w.member), "home", 500, Some(cur)).await;
        cur = next;
        apply_feed(&mut copy, &items);
        assert_eq!(copy[&rref(&n)]["source_note_id"], want, "the member's synced copy after {vis}");
        assert_eq!(copy.contains_key(&rref(&src)), vis == "household");
        assert_eq!(ver(&copy[&rref(&n)]), 1, "the note itself wasn't edited");
    }
    // A record that names a private one through a masked field can itself be shared.
    let p = ts.create(b(&w.owner), "home", "notes", json!({"title": "later shared", "visibility": "private", "source_note_id": id(&src)})).await;
    let r = ts.patch(&path(&p), b(&w.owner), &json!({"expected_version": 1, "visibility": "household"})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(ts.get(&path(&p), b(&w.member)).await.json["source_note_id"], mask());
}
