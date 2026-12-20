//! BACKEND §16 rule 2, derived data follows its source: cards, links and drafts. Ported from
//! TimeStamp's `inv_p4_links_test.go`.
#![allow(non_snake_case)]

mod common;
use common::*;

fn missing(t: &str) -> String {
    format!("notes:{t}:{}", homebrew_server::util::new_id())
}

#[tokio::test]
async fn ts_TestInvP4CardsHiddenEqualsMissing() {
    let w = world();
    let ts = &w.ts;
    let fam = note(ts, &w.owner, "home", "family note", "household").await;
    let fam_item = item(ts, &w.owner, "home", &id(&fam), "family item").await;
    let privn = note(ts, &w.owner, "home", "SECRETP4L private", "private").await;
    let privi = item(ts, &w.owner, "home", &id(&privn), "SECRETP4L private item").await;
    let deln = note(ts, &w.owner, "home", "SECRETP4L deleted", "household").await;
    assert_eq!(ts.delete(&format!("/api/v1/households/home/notes/{}", id(&deln)), b(&w.owner)).await.code(), 204);
    let other = note(ts, &w.stranger, "away", "SECRETP4L away", "household").await;
    let (_, fam_key) = ts.mint(&w.owner, "mcp", &["read"], &["*"], &["household"]);

    let for_member = vec![
        ("owner's private note", rref(&privn), missing("note")),
        ("owner's private item", rref(&privi), missing("item")),
        ("a soft-deleted note", rref(&deln), missing("note")),
        ("a note in another household", rref(&other), missing("note")),
        ("another app's record", "cypherlog:project:7".to_string(), missing("note")),
        ("an unknown type", format!("notes:nosuch:{}", homebrew_server::util::new_id()), missing("note")),
    ];
    let for_key = vec![("owner's own private note", rref(&privn), missing("note")), ("owner's own private item", rref(&privi), missing("item"))];
    let for_reader = vec![("owner's private note", rref(&privn), missing("note"))];
    let mut n = 0;
    for (who, cred, cases) in [("member", b(&w.member), &for_member), ("household-only key", Cred::Bearer(&fam_key), &for_key), ("reader", b(&w.reader), &for_reader), ("admin", b(&w.admin), &for_member)] {
        for (what, hidden, miss) in cases.iter() {
            for route in [format!("/api/v1/cards/{}", homebrew_server::mcp::enc(hidden)), format!("/api/v1/links?ref={}", homebrew_server::mcp::enc(hidden)), format!("/api/v1/records/{}", homebrew_server::mcp::enc(hidden))] {
                let mroute = route.replace(&homebrew_server::mcp::enc(hidden), &homebrew_server::mcp::enc(miss));
                let h = ts.get(&route, cred).await;
                let m = ts.get(&mroute, cred).await;
                assert_eq!((h.code(), &h.body), (m.code(), &m.body), "{who}: {route} for {what} differs from missing");
                assert_eq!((h.code(), h.json.clone()), (404, json!({"error": "not found"})), "{who}: {route}");
                assert!(!String::from_utf8_lossy(&h.body).contains("SECRETP4L"));
                n += 1;
            }
        }
    }
    assert!(n >= 40, "only {n} comparisons");
    // The owner sees their own.
    for r in [rref(&privn), rref(&privi), rref(&fam)] {
        let c = ts.get(&format!("/api/v1/cards/{}", homebrew_server::mcp::enc(&r)), b(&w.owner)).await;
        assert_eq!(c.code(), 200, "{r}");
        assert_eq!(c.json["ref"], json!(r));
    }
    // Card shape.
    let c = ts.get(&format!("/api/v1/cards/{}", homebrew_server::mcp::enc(&rref(&fam))), b(&w.member)).await;
    for k in ["ref", "household", "type", "title", "summary", "icon", "date", "figures", "url", "updated_utc"] {
        assert!(c.json.get(k).is_some(), "card lacks {k}: {}", c.json);
    }
    assert!(c.json["url"].as_str().unwrap().starts_with(homebrew_server::testkit::PUBLIC_URL));
    // Malformed refs are 400.
    for bad in ["notes:note", "notes::x", "nocolons", "notes:note:a b", &format!("notes:note:{}", "a".repeat(300))] {
        for route in [format!("/api/v1/cards/{}", homebrew_server::mcp::enc(bad)), format!("/api/v1/links?ref={}", homebrew_server::mcp::enc(bad))] {
            let r = ts.get(&route, b(&w.member)).await;
            assert_eq!((r.code(), r.json.clone()), (400, json!({"error": "invalid ref"})), "{route}");
        }
    }
    // A batch leaves hidden and missing alike out, in order, each once.
    let with_hidden = json!({"refs": [rref(&fam), rref(&privn), "bad ref", rref(&fam_item), rref(&fam), rref(&privi)]});
    let with_missing = json!({"refs": [rref(&fam), missing("note"), "bad ref", rref(&fam_item), rref(&fam), missing("item")]});
    let h = ts.post("/api/v1/cards", b(&w.member), &with_hidden).await;
    let m = ts.post("/api/v1/cards", b(&w.member), &with_missing).await;
    assert_eq!((h.code(), &h.body), (m.code(), &m.body));
    let refs: Vec<&str> = h.json["cards"].as_array().unwrap().iter().map(|c| c["ref"].as_str().unwrap()).collect();
    assert_eq!(refs, vec![rref(&fam), rref(&fam_item)]);
    for k in [0usize, 101] {
        let r = ts.post("/api/v1/cards", b(&w.member), &json!({"refs": vec![rref(&fam); k]})).await;
        assert_eq!((r.code(), r.json.clone()), (400, json!({"error": "invalid refs"})), "batch of {k}");
    }
    // Cards need read.
    let (_, draft_key) = ts.mint(&w.owner, "mcp", &["draft"], &["*"], &["private", "household"]);
    assert_eq!(ts.get(&format!("/api/v1/cards/{}", homebrew_server::mcp::enc(&rref(&fam))), Cred::Bearer(&draft_key)).await.code(), 403);
}

async fn links_of(ts: &TestServer, cred: Cred<'_>, r: &str) -> (Vec<String>, Vec<String>) {
    let res = ts.get(&format!("/api/v1/links?ref={}", homebrew_server::mcp::enc(r)), cred).await;
    assert_eq!(res.code(), 200, "{}", String::from_utf8_lossy(&res.body));
    let f = |k: &str| res.json[k].as_array().unwrap().iter().map(|l| format!("{} {}", l["ref"].as_str().unwrap(), l["relation"].as_str().unwrap())).collect::<Vec<_>>();
    (f("links"), f("linked_from"))
}

#[tokio::test]
async fn ts_TestInvP4LinksNeverNameHidden() {
    let w = world();
    let ts = &w.ts;
    let hub = note(ts, &w.owner, "home", "hub", "household").await;
    let fam = note(ts, &w.owner, "home", "family", "household").await;
    let later = note(ts, &w.owner, "home", "soon private", "household").await;
    let privn = note(ts, &w.owner, "home", "private", "private").await;
    for (target, rel) in [(rref(&fam), "about"), (rref(&later), "related"), ("cypherlog:project:7".to_string(), "about")] {
        let r = ts.post(&format!("/api/v1/households/home/notes/{}/links", id(&hub)), b(&w.owner), &json!({"ref": target, "relation": rel})).await;
        assert_eq!(r.code(), 201, "{}", String::from_utf8_lossy(&r.body));
    }
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&fam)), b(&w.owner), &json!({"expected_version": 1, "links": [{"ref": rref(&hub), "relation": "about"}]})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&privn)), b(&w.owner), &json!({"expected_version": 1, "links": [{"ref": rref(&hub), "relation": "about"}]})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    // The target narrows after the link was made (no household record names it: allowed).
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&later)), b(&w.owner), &json!({"expected_version": 1, "visibility": "private"})).await;
    assert_eq!(r.code(), 409, "narrowing a note a household note links to must be refused: {}", String::from_utf8_lossy(&r.body));
    // Drop the link, then narrow.
    let r = ts.delete(&format!("/api/v1/households/home/notes/{}/links?ref={}&relation=related", id(&hub), homebrew_server::mcp::enc(&rref(&later))), b(&w.owner)).await;
    assert_eq!(r.code(), 204);
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&later)), b(&w.owner), &json!({"expected_version": 1, "visibility": "private"})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    // The private note links to the hub: the member never hears of it.
    let (links, from) = links_of(ts, b(&w.member), &rref(&hub)).await;
    assert_eq!(links, vec!["cypherlog:project:7 about".to_string(), format!("{} about", rref(&fam))]);
    assert_eq!(from, vec![format!("{} about", rref(&fam))], "the member's linked_from names the owner's private note");
    let (_, from) = links_of(ts, b(&w.owner), &rref(&hub)).await;
    let mut want = vec![format!("{} about", rref(&fam)), format!("{} about", rref(&privn))];
    want.sort();
    assert_eq!(from, want);
    let (_, fam_key) = ts.mint(&w.owner, "mcp", &["read"], &["*"], &["household"]);
    let (_, from) = links_of(ts, Cred::Bearer(&fam_key), &rref(&hub)).await;
    assert_eq!(from, vec![format!("{} about", rref(&fam))], "a household-only key's linked_from");
    // A record's own `links` never names what the reader can't see.
    let got = ts.get(&format!("/api/v1/households/home/notes/{}", id(&hub)), b(&w.member)).await;
    assert!(!String::from_utf8_lossy(&got.body).contains(&id(&privn)));
}

#[tokio::test]
async fn ts_TestInvP4LinkAudienceRule() {
    let w = world();
    let ts = &w.ts;
    let hub = note(ts, &w.owner, "home", "hub", "household").await;
    let fam = note(ts, &w.owner, "home", "family", "household").await;
    let privn = note(ts, &w.owner, "home", "private", "private").await;
    let mine = note(ts, &w.member, "home", "member private", "private").await;
    let deln = note(ts, &w.owner, "home", "deleted", "household").await;
    assert_eq!(ts.delete(&format!("/api/v1/households/home/notes/{}", id(&deln)), b(&w.owner)).await.code(), 204);
    let other = note(ts, &w.stranger, "away", "away", "household").await;
    let links = format!("/api/v1/households/home/notes/{}/links", id(&hub));
    let refused = |what: &str, h: &homebrew_server::testkit::Resp, m: &homebrew_server::testkit::Resp| {
        assert_eq!((h.code(), &h.body), (m.code(), &m.body), "{what}: differs from a missing target");
        assert_eq!((h.code(), h.json.clone()), (400, json!({"error": "validation error: unknown record reference"})), "{what}");
    };
    let narrower = [("a private note", rref(&privn)), ("another member's private note", rref(&mine)), ("a soft-deleted note", rref(&deln)), ("another household's note", rref(&other))];
    for (what, r) in &narrower {
        let h = ts.post(&links, b(&w.owner), &json!({"ref": r, "relation": "about"})).await;
        let m = ts.post(&links, b(&w.owner), &json!({"ref": missing("note"), "relation": "about"})).await;
        refused(&format!("household note linking to {what}"), &h, &m);
        // The same rule on create and edit, and for placement references.
        let h = ts.post("/api/v1/households/home/notes", b(&w.owner), &json!({"title": "x", "visibility": "household", "links": [{"ref": r}]})).await;
        let m = ts.post("/api/v1/households/home/notes", b(&w.owner), &json!({"title": "x", "visibility": "household", "links": [{"ref": missing("note")}]})).await;
        refused(&format!("creating a household note linking to {what}"), &h, &m);
        let h = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&fam)), b(&w.owner), &json!({"expected_version": 1, "links": [{"ref": r}]})).await;
        let m = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&fam)), b(&w.owner), &json!({"expected_version": 1, "links": [{"ref": missing("note")}]})).await;
        refused(&format!("editing a household note to link to {what}"), &h, &m);
        let rid = r.rsplit(':').next().unwrap();
        let h = ts.post("/api/v1/households/home/notes", b(&w.owner), &json!({"title": "x", "visibility": "household", "related_note_id": rid})).await;
        let m = ts.post("/api/v1/households/home/notes", b(&w.owner), &json!({"title": "x", "visibility": "household", "related_note_id": homebrew_server::util::new_id()})).await;
        refused(&format!("a household note placed on {what}"), &h, &m);
    }
    let me = ts.post(&links, b(&w.owner), &json!({"ref": rref(&hub)})).await;
    assert_eq!(me.code(), 400, "a note linking to itself");
    // A private note may name its owner's private notes and any household note.
    let r = ts.post(&format!("/api/v1/households/home/notes/{}/links", id(&privn)), b(&w.owner), &json!({"ref": rref(&fam)})).await;
    assert_eq!(r.code(), 201);
    let p2 = note(ts, &w.owner, "home", "private 2", "private").await;
    let r = ts.post(&format!("/api/v1/households/home/notes/{}/links", id(&p2)), b(&w.owner), &json!({"ref": rref(&privn)})).await;
    assert_eq!(r.code(), 201);
    // But not another member's private note.
    let r = ts.post(&format!("/api/v1/households/home/notes/{}/links", id(&p2)), b(&w.owner), &json!({"ref": rref(&mine)})).await;
    assert_eq!(r.code(), 400);
    // Someone else's private note answers as missing.
    let h = ts.post(&format!("/api/v1/households/home/notes/{}/links", id(&privn)), b(&w.member), &json!({"ref": "cypherlog:project:1"})).await;
    let m = ts.post(&format!("/api/v1/households/home/notes/{}/links", homebrew_server::util::new_id()), b(&w.member), &json!({"ref": "cypherlog:project:1"})).await;
    assert_eq!((h.code(), &h.body), (m.code(), &m.body));
    assert_eq!(h.code(), 404);
    // A reader can't link.
    assert_eq!(ts.post(&links, b(&w.reader), &json!({"ref": "cypherlog:project:1"})).await.code(), 403);
    // Idempotent add, checked relations, remove once.
    let r = ts.post(&links, b(&w.owner), &json!({"ref": rref(&fam), "relation": " about "})).await;
    assert_eq!((r.code(), r.json["relation"].clone()), (201, json!("about")));
    assert_eq!(ts.post(&links, b(&w.owner), &json!({"ref": rref(&fam), "relation": "about"})).await.code(), 200);
    assert_eq!(ts.post(&links, b(&w.owner), &json!({"ref": "cypherlog:project:1", "relation": "x".repeat(65)})).await.code(), 400);
    assert_eq!(ts.post(&links, b(&w.owner), &json!({"ref": "cypherlog:project:1", "relation": "a\nb"})).await.code(), 400);
    assert_eq!(ts.post(&links, b(&w.owner), &json!({"ref": "fiatlife:budget:9"})).await.code(), 201);
    let del = format!("{links}?ref=fiatlife%3Abudget%3A9");
    assert_eq!(ts.delete(&del, b(&w.owner)).await.code(), 204);
    assert_eq!(ts.delete(&del, b(&w.owner)).await.code(), 404);
    // Narrowing a note that household notes name is refused.
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&fam)), b(&w.owner), &json!({"expected_version": 1, "visibility": "private"})).await;
    assert_eq!(r.code(), 409, "{}", String::from_utf8_lossy(&r.body));
}

/// Rule 6 (agents only draft) and rule 2: a draft changes nothing until a person approves it.
#[tokio::test]
async fn ts_TestInvP4ProposalsChangeNothingUntilApproved() {
    let w = world();
    let ts = &w.ts;
    let fam = note(ts, &w.owner, "home", "family", "household").await;
    let (_, agent) = ts.mint(&w.owner, "mcp", &["read", "draft"], &["*"], &["private", "household"]);
    let snap = || ts.sql(|c| c.query_row("SELECT (SELECT count(*) FROM notes) || '/' || (SELECT count(*) FROM record_links) || '/' || (SELECT value FROM server_meta WHERE key = 'change_seq')", [], |r| r.get::<_, String>(0)).unwrap());
    let before = snap();
    // An agent can't write directly.
    assert_eq!(ts.post("/api/v1/households/home/notes", Cred::Bearer(&agent), &json!({"title": "direct"})).await.code(), 403);
    assert_eq!(ts.patch(&format!("/api/v1/households/home/notes/{}", id(&fam)), Cred::Bearer(&agent), &json!({"expected_version": 1, "title": "x"})).await.code(), 403);
    assert_eq!(ts.post(&format!("/api/v1/households/home/notes/{}/links", id(&fam)), Cred::Bearer(&agent), &json!({"ref": "x:y:z"})).await.code(), 403);
    // Drafts of a new note, an edit, and a link.
    let d1 = ts.post("/api/v1/households/home/drafts", Cred::Bearer(&agent), &json!({"record_type": "note", "content": {"title": "proposed", "visibility": "household"}, "note": "from the agent"})).await;
    assert_eq!(d1.code(), 201, "{}", String::from_utf8_lossy(&d1.body));
    assert!(d1.json["drafted_by"].as_str().unwrap().starts_with("agent:"));
    let d2 = ts.post("/api/v1/households/home/drafts", Cred::Bearer(&agent), &json!({"record_type": "note", "target_id": id(&fam), "content": {"title": "renamed"}})).await;
    assert_eq!(d2.code(), 201, "{}", String::from_utf8_lossy(&d2.body));
    let d3 = ts.post("/api/v1/households/home/drafts", Cred::Bearer(&agent), &json!({"record_type": "link", "content": {"from_ref": rref(&fam), "to_ref": "cypherlog:project:3", "relation": "about"}})).await;
    assert_eq!(d3.code(), 201, "{}", String::from_utf8_lossy(&d3.body));
    assert_eq!(snap(), before, "drafting changed records, links or the feed");
    // Nobody else sees them, and the agent can't approve.
    let l = ts.get("/api/v1/households/home/drafts", b(&w.member)).await;
    assert_eq!(l.json["drafts"], json!([]));
    assert_eq!(ts.post(&format!("/api/v1/households/home/drafts/{}/done", id(&d1.json)), Cred::Bearer(&agent), &json!({})).await.code(), 403);
    assert_eq!(snap(), before);
    // The person approves; each write runs the direct route's checks.
    let a1 = ts.post(&format!("/api/v1/households/home/drafts/{}/done", id(&d1.json)), b(&w.owner), &json!({})).await;
    assert_eq!(a1.code(), 200, "{}", String::from_utf8_lossy(&a1.body));
    assert_eq!(a1.json["title"], "proposed");
    assert_eq!(a1.json["created_by"], json!(format!("user:{}", w.owner.id)), "an approved record says the person wrote it");
    let a2 = ts.post(&format!("/api/v1/households/home/drafts/{}/done", id(&d2.json)), b(&w.owner), &json!({})).await;
    assert_eq!((a2.code(), a2.json["title"].clone()), (200, json!("renamed")));
    let a3 = ts.post(&format!("/api/v1/households/home/drafts/{}/done", id(&d3.json)), b(&w.owner), &json!({})).await;
    assert_eq!(a3.code(), 200, "{}", String::from_utf8_lossy(&a3.body));
    assert_eq!(ts.count("SELECT count(*) FROM drafts"), 0);
    assert_eq!(ts.count("SELECT count(*) FROM approvals"), 3);
    // A stale edit draft fails and is kept.
    let d4 = ts.post("/api/v1/households/home/drafts", Cred::Bearer(&agent), &json!({"record_type": "note", "target_id": id(&fam), "content": {"title": "stale"}})).await;
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&fam)), b(&w.owner), &json!({"expected_version": 2, "title": "moved on"})).await;
    assert_eq!(r.code(), 200);
    let a4 = ts.post(&format!("/api/v1/households/home/drafts/{}/done", id(&d4.json)), b(&w.owner), &json!({})).await;
    assert_eq!(a4.code(), 409);
    assert_eq!(ts.count("SELECT count(*) FROM drafts"), 1);
}
