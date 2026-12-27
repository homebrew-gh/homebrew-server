//! The change feed (BACKEND §7, §16 rule 2 for the feed; TimeStamp SCHEMA §12.2). Ported from
//! TimeStamp's `inv_p4_changes_test.go`.
#![allow(non_snake_case)]

mod common;
use std::collections::BTreeMap;

use common::*;
use homebrew_server::testkit::{apply_feed, page_items};

/// A sync client keeping a copy of one household for one credential.
struct Client {
    name: String,
    tok: String,
    cursor: Option<String>,
    copy: BTreeMap<String, Value>,
    bodies: Vec<String>,
}

impl Client {
    fn new(name: &str, tok: &str) -> Self {
        Client { name: name.into(), tok: tok.into(), cursor: None, copy: BTreeMap::new(), bodies: vec![] }
    }

    /// One page, with the shape checks TimeStamp's client makes.
    async fn page(&mut self, ts: &TestServer, slug: &str, limit: usize) -> (Vec<Value>, bool) {
        let mut p = format!("/api/v1/households/{slug}/changes?limit={limit}");
        if let Some(c) = &self.cursor {
            p.push_str(&format!("&cursor={c}"));
        }
        let r = ts.get(&p, Cred::Bearer(&self.tok)).await;
        assert_eq!(r.code(), 200, "{} changes: {}", self.name, String::from_utf8_lossy(&r.body));
        let body = String::from_utf8_lossy(&r.body).to_string();
        assert!(!body.contains("change_seq"), "{}: the feed sends change_seq: {body}", self.name);
        let o = r.json.as_object().expect("object");
        assert!(o["changed"].is_array() && o["removed"].is_array() && o["next_cursor"].is_string() && o["more"].is_boolean() && o.len() == 4, "{}: shape {body}", self.name);
        for m in r.json["changed"].as_array().unwrap() {
            let id = m["id"].as_str().unwrap();
            assert!(m["ref"].as_str().unwrap().ends_with(id), "{}: ref {m}", self.name);
            assert!(m["deleted"].is_boolean(), "{}: changed item lacks deleted", self.name);
            if m["deleted"] == true {
                let keys: Vec<&String> = m.as_object().unwrap().keys().collect();
                assert_eq!(keys.len(), 4, "{}: a deleted marker carries more than ref, id, pos, deleted: {m}", self.name);
            }
        }
        for m in r.json["removed"].as_array().unwrap() {
            assert_eq!(m.as_object().unwrap().len(), 3, "{}: removed item must be exactly {{ref, id, pos}}: {m}", self.name);
        }
        let items = page_items(&r.json);
        for (i, it) in items.iter().enumerate() {
            assert_eq!(it["pos"].as_u64(), Some(i as u64 + 1), "{}: pos values are not 1..n", self.name);
        }
        assert!(items.len() <= limit, "{}: {} items with limit {limit}", self.name, items.len());
        let more = r.json["more"].as_bool().unwrap();
        assert!(!(more && items.is_empty()), "{}: more on an empty page", self.name);
        self.cursor = r.json["next_cursor"].as_str().map(str::to_string);
        self.bodies.push(body);
        (items, more)
    }

    /// Page to the end, apply everything, and check nothing came twice.
    async fn run(&mut self, ts: &TestServer, slug: &str, limit: usize) -> Vec<Value> {
        let mut all = vec![];
        loop {
            let (items, more) = self.page(ts, slug, limit).await;
            all.extend(items);
            if !more {
                break;
            }
        }
        let mut seen = std::collections::HashSet::new();
        for it in &all {
            assert!(seen.insert(it["ref"].as_str().unwrap().to_string()), "{}: {} came twice in one run", self.name, it["ref"]);
        }
        apply_feed(&mut self.copy, &all);
        all
    }

    async fn must_match_listing(&self, ts: &TestServer, slug: &str, when: &str) {
        let want = listing(ts, Cred::Bearer(&self.tok), slug).await;
        let got: BTreeMap<String, Value> = self.copy.clone();
        let wk: Vec<&String> = want.keys().collect();
        let gk: Vec<&String> = got.keys().collect();
        assert_eq!(gk, wk, "{} {when}: synced copy differs from the listing", self.name);
        for (k, v) in &want {
            assert_eq!(&got[k], v, "{} {when}: {k} differs", self.name);
        }
    }
}

#[tokio::test]
async fn ts_TestInvP4SyncCopyMatchesTheList() {
    let w = world();
    let ts = &w.ts;
    let (_, fam_tok) = ts.mint(&w.owner, "api", &["read"], &["*"], &["household"]);
    let (_, mcp_tok) = ts.mint(&w.owner, "mcp", &["read"], &["*"], &["private", "household"]);
    let mut clients = vec![
        Client::new("owner", &w.owner.session),
        Client::new("member", &w.member.session),
        Client::new("reader", &w.reader.session),
        Client::new("owner-household-token", &fam_tok),
        Client::new("owner-mcp-token", &mcp_tok),
    ];
    let sizes = [1usize, 7, 500];
    let mut round = 0;
    let mut rounds_run = 0;
    macro_rules! sync_all {
        ($when:expr) => {{
            round += 1;
            for (i, c) in clients.iter_mut().enumerate() {
                c.run(ts, "home", sizes[(round + i) % 3]).await;
                c.must_match_listing(ts, "home", $when).await;
            }
            rounds_run += 1;
        }};
    }

    let f1 = note(ts, &w.owner, "home", "F1 picnic", "household").await;
    let p1 = note(ts, &w.owner, "home", "P1 diary", "private").await;
    let f3 = note(ts, &w.owner, "home", "F3 doomed", "household").await;
    let a1 = note(ts, &w.member, "home", "A1 member household", "household").await;
    note(ts, &w.member, "home", "AP member private", "private").await;
    for i in 0..9 {
        item(ts, &w.owner, "home", &id(&f1), &format!("f1 item {i}")).await;
    }
    item(ts, &w.owner, "home", &id(&p1), "p1 item").await;
    sync_all!("after the first records (full listing)");

    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&f1)), b(&w.owner), &json!({"expected_version": 1, "title": "F1 picnic, revised"})).await;
    assert_eq!(r.code(), 200);
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&a1)), b(&w.owner), &json!({"expected_version": 1, "archived": true})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    sync_all!("after an edit and an archive");

    // Narrowing a household note removes it, and its items, from everyone else's copy.
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&f1)), b(&w.owner), &json!({"expected_version": 2, "visibility": "private"})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&p1)), b(&w.owner), &json!({"expected_version": 1, "visibility": "household"})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    sync_all!("after narrowing F1 and widening P1");
    assert!(!clients[1].copy.contains_key(&rref(&f1)), "member still holds F1 after it was narrowed");

    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&p1)), b(&w.owner), &json!({"expected_version": 2, "visibility": "private"})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    let r = ts.delete(&format!("/api/v1/households/home/notes/{}", id(&a1)), b(&w.member)).await;
    assert_eq!(r.code(), 204);
    sync_all!("after narrowing P1 back and a soft delete");
    assert!(!clients[1].copy.contains_key(&rref(&p1)), "member still holds P1 after it was narrowed back");

    let r = ts.post(&format!("/api/v1/households/home/notes/{}/restore", id(&a1)), b(&w.member), &json!({})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    let f2 = note(ts, &w.owner, "home", "F2 later", "household").await;
    item(ts, &w.member, "home", &id(&f2), "f2 item").await;
    sync_all!("after a restore and a new note");

    let r = ts.delete(&format!("/api/v1/households/home/notes/{}?hard=true", id(&f3)), b(&w.owner)).await;
    assert_eq!(r.code(), 204);
    let r = ts.delete(&format!("/api/v1/households/home/notes/{}?hard=true", id(&f2)), b(&w.owner)).await;
    assert_eq!(r.code(), 204);
    let r = ts.delete(&format!("/api/v1/households/home/notes/{}?hard=true", id(&p1)), b(&w.owner)).await;
    assert_eq!(r.code(), 204);
    sync_all!("after hard deletes, with children");

    // A fresh client agrees with the long-running ones, at every page size.
    for c in &clients {
        for size in sizes {
            let mut fresh = Client::new(&format!("{}-fresh-{size}", c.name), &c.tok);
            fresh.run(ts, "home", size).await;
            fresh.must_match_listing(ts, "home", "on a fresh full listing").await;
        }
    }
    // Floor: every round ran every client, and the owner's copy is not trivially empty.
    assert_eq!(rounds_run, 6);
    assert!(clients[0].copy.len() >= 10, "owner's copy holds {}", clients[0].copy.len());
}

#[tokio::test]
async fn ts_TestInvP4ChangesRevealNothingHidden() {
    let w = world();
    let ts = &w.ts;
    let (_, fam_tok) = ts.mint(&w.owner, "api", &["read"], &["*"], &["household"]);
    let mut member = Client::new("member", &w.member.session);
    let mut tokc = Client::new("owner-household-token", &fam_tok);
    let mut reader = Client::new("reader", &w.reader.session);
    note(ts, &w.owner, "home", "visible", "household").await;
    let doomed = note(ts, &w.owner, "home", "deleted before the late joiner", "household").await;
    for c in [&mut member, &mut tokc, &mut reader] {
        c.run(ts, "home", 2).await;
    }

    let mut hidden = vec![];
    let p = note(ts, &w.owner, "home", "HIDDEN private", "private").await;
    item(ts, &w.owner, "home", &id(&p), "HIDDEN item").await;
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&p)), b(&w.owner), &json!({"expected_version": 1, "title": "HIDDEN private 2"})).await;
    assert_eq!(r.code(), 200);
    let r = ts.delete(&format!("/api/v1/households/home/notes/{}?hard=true", id(&p)), b(&w.owner)).await;
    assert_eq!(r.code(), 204);
    hidden.push(id(&p));
    let q = note(ts, &w.owner, "home", "HIDDEN soft deleted", "private").await;
    let r = ts.delete(&format!("/api/v1/households/home/notes/{}", id(&q)), b(&w.owner)).await;
    assert_eq!(r.code(), 204);
    hidden.push(id(&q));
    // Activity in another household.
    let away = note(ts, &w.stranger, "away", "HIDDEN away", "household").await;
    hidden.push(id(&away));

    for c in [&mut member, &mut reader] {
        let (items, more) = c.page(ts, "home", 500).await;
        assert!(items.is_empty() && !more, "{}'s feed after only hidden activity holds {items:?}", c.name);
    }
    let (items, _) = tokc.page(ts, "home", 500).await;
    assert!(items.is_empty(), "a household-only token's feed shows {items:?} after private activity");

    // A soft delete of a visible note reaches the member only as a marker.
    let r = ts.delete(&format!("/api/v1/households/home/notes/{}", id(&doomed)), b(&w.owner)).await;
    assert_eq!(r.code(), 204);
    let (items, _) = member.page(ts, "home", 500).await;
    assert!(items.len() == 1 && items[0]["id"] == doomed["id"] && items[0]["deleted"] == true, "member after a visible soft delete: {items:?}");
    let r = ts.delete(&format!("/api/v1/households/home/notes/{}?hard=true", id(&doomed)), b(&w.owner)).await;
    assert_eq!(r.code(), 204);

    // A person who joins after the deletion never sees it named (the floor).
    let late = ts.person("late", false);
    ts.join(&w.home, &late, "contributor");
    let mut latec = Client::new("late", &late.session);
    latec.run(ts, "home", 1).await;
    assert!(!latec.bodies.join("\n").contains(&id(&doomed)), "the late joiner's first listing names a note deleted before they joined");
    // The reader, who saw it, hears of the removal.
    let ri = reader.run(ts, "home", 500).await;
    assert!(ri.iter().any(|it| it["id"] == doomed["id"] && (it["removed"] == true || it["deleted"] == true)), "reader was never told of the deletion: {ri:?}");

    for c in [&member, &tokc, &reader, &latec] {
        let all = c.bodies.join("\n");
        assert!(!all.contains("HIDDEN"), "{}'s feed carries hidden text", c.name);
        for h in &hidden {
            assert!(!all.contains(h.as_str()), "{}'s feed names hidden record {h}", c.name);
        }
    }
}

#[tokio::test]
async fn ts_TestInvP4ChangesCursors() {
    let w = world();
    let ts = &w.ts;
    note(ts, &w.owner, "home", "one", "household").await;
    let mut m = Client::new("member", &w.member.session);
    m.run(ts, "home", 500).await;
    let cur = m.cursor.clone().unwrap();

    // Opaque: same length whatever the counter, fresh every time, never readable.
    for _ in 0..30 {
        note(ts, &w.owner, "home", "busy", "private").await;
    }
    m.page(ts, "home", 500).await;
    let cur2 = m.cursor.clone().unwrap();
    assert!(cur2.len() == cur.len() && cur2 != cur, "cursors {cur} then {cur2}");
    let raw = homebrew_server::util::b64url_decode(&cur).expect("base64url without padding");
    assert_eq!(raw.len(), 61, "a sealed cursor is nonce + fields + tag");
    let epoch: String = ts.sql(|c| c.query_row("SELECT value FROM server_meta WHERE key = 'sync_epoch'", [], |r| r.get(0)).unwrap());
    assert!(!epoch.is_empty() && !cur.contains(&epoch) && !String::from_utf8_lossy(&raw).contains(&epoch));
    let r = ts.get(&format!("/api/v1/households/home/changes?cursor={cur}"), b(&w.member)).await;
    assert_eq!(r.code(), 200, "an older cursor of one's own");

    let resync = |what: &'static str, slug: &'static str, tok: String, c: String| async move {
        let r = ts.get(&format!("/api/v1/households/{slug}/changes?cursor={c}"), Cred::Bearer(&tok)).await;
        assert_eq!((r.code(), r.json.clone()), (410, json!({"error": "resync"})), "{what}");
    };
    resync("member's cursor used by the reader", "home", w.reader.session.clone(), cur.clone()).await;
    resync("member's cursor used by the owner", "home", w.owner.session.clone(), cur.clone()).await;
    let other = ts.household("other", &w.member);
    let _ = other;
    resync("a home cursor on another household", "other", w.member.session.clone(), cur.clone()).await;
    let mut bts = cur.clone().into_bytes();
    let mid = bts.len() / 2;
    bts[mid] = if bts[mid] == b'A' { b'B' } else { b'A' };
    resync("a tampered cursor", "home", w.member.session.clone(), String::from_utf8(bts).unwrap()).await;

    // A key whose access is edited starts over.
    let r = ts.post("/api/v1/auth/tokens", b(&w.owner), &json!({"kind": "mcp", "label": "k", "allowed_visibilities": ["household"], "scopes": ["read"]})).await;
    assert_eq!(r.code(), 201, "{}", String::from_utf8_lossy(&r.body));
    let key = r.json["token"].as_str().unwrap().to_string();
    let key_id = r.json["id"].as_str().unwrap().to_string();
    let mut kc = Client::new("key", &key);
    kc.run(ts, "home", 500).await;
    let r = ts.patch(&format!("/api/v1/auth/tokens/{key_id}"), b(&w.owner), &json!({"allowed_visibilities": ["household", "private"]})).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    resync("a key's cursor after its visibilities changed", "home", key.clone(), kc.cursor.clone().unwrap()).await;

    // Malformed cursors and limits.
    for bad in ["abc", "!!!!", &"A".repeat(500), &format!("{cur}AA")] {
        let r = ts.get(&format!("/api/v1/households/home/changes?cursor={}", homebrew_server::mcp::enc(bad)), b(&w.member)).await;
        assert_eq!((r.code(), r.json.clone()), (400, json!({"error": "invalid cursor"})), "cursor {bad}");
    }
    for lim in ["0", "1001", "x", "1.5", "-1", ""] {
        let r = ts.get(&format!("/api/v1/households/home/changes?limit={lim}"), b(&w.member)).await;
        if lim.is_empty() {
            assert_eq!(r.code(), 200, "an empty limit takes the default");
        } else {
            assert_eq!((r.code(), r.json.clone()), (400, json!({"error": "invalid limit"})), "limit {lim}");
        }
    }

    // Access: a key without read is refused; a household the caller isn't in looks missing.
    let (_, noread) = ts.mint(&w.member, "api", &["draft"], &["*"], &["household"]);
    assert_eq!(ts.get("/api/v1/households/home/changes", Cred::Bearer(&noread)).await.code(), 403);
    let a = ts.get("/api/v1/households/away/changes", b(&w.member)).await;
    let z = ts.get("/api/v1/households/no-such-household/changes", b(&w.member)).await;
    assert_eq!((a.code(), a.body), (z.code(), z.body), "a household one isn't in differs from a missing one");

    // Pruned removals and an older database copy both mean resync.
    let c = m.cursor.clone().unwrap();
    ts.sql(|db| db.execute("UPDATE server_meta SET value = '999999' WHERE key = 'removals_pruned_seq'", []).unwrap());
    resync("a cursor older than pruned removals", "home", w.member.session.clone(), c.clone()).await;
    ts.sql(|db| db.execute("UPDATE server_meta SET value = '0' WHERE key = 'removals_pruned_seq'", []).unwrap());
    ts.sql(|db| db.execute("UPDATE server_meta SET value = CAST(CAST(value AS INTEGER) - 5 AS TEXT) WHERE key = 'change_seq'", []).unwrap());
    resync("a cursor past the counter (an older copy restored)", "home", w.member.session.clone(), c.clone()).await;
    ts.sql(|db| db.execute("UPDATE server_meta SET value = CAST(CAST(value AS INTEGER) + 5 AS TEXT) WHERE key = 'change_seq'", []).unwrap());
    ts.sql(|db| homebrew_server::db::rotate_sync_epoch(db).unwrap());
    resync("a cursor from before a restore (new epoch)", "home", w.member.session.clone(), c).await;
}

#[tokio::test]
async fn ts_TestInvP4ChangesStartNow() {
    let w = world();
    let ts = &w.ts;
    let before = note(ts, &w.owner, "home", "before", "household").await;
    note(ts, &w.owner, "home", "HIDDEN before", "private").await;
    let r = ts.get("/api/v1/households/home/changes?start=now", b(&w.member)).await;
    assert_eq!(r.code(), 200);
    assert_eq!(r.json["changed"], json!([]));
    assert_eq!(r.json["removed"], json!([]));
    assert_eq!(r.json["more"], json!(false));
    assert_eq!(r.json.as_object().unwrap().len(), 4);
    let cur = r.json["next_cursor"].as_str().unwrap().to_string();
    assert_eq!(homebrew_server::util::b64url_decode(&cur).unwrap().len(), 61);

    let mut full = Client::new("member full", &w.member.session);
    full.run(ts, "home", 1).await;
    let mut now = Client::new("member now", &w.member.session);
    now.cursor = Some(cur.clone());
    let after = note(ts, &w.owner, "home", "after", "household").await;
    note(ts, &w.owner, "home", "HIDDEN after", "private").await;
    let r = ts.delete(&format!("/api/v1/households/home/notes/{}?hard=true", id(&before)), b(&w.owner)).await;
    assert_eq!(r.code(), 204);
    let got = now.run(ts, "home", 500).await;
    let want = full.run(ts, "home", 500).await;
    let describe = |v: &[Value]| v.iter().map(|i| format!("{}:{}:{}", i["removed"].as_bool().unwrap_or(false), i["id"], i["pos"])).collect::<Vec<_>>().join(" ");
    assert_eq!(describe(&got), describe(&want), "after start=now vs after a full listing");
    assert!(got.len() == 2 && got[0]["id"] == after["id"] && got[1]["removed"] == true && got[1]["id"] == before["id"], "{}", describe(&got));
    assert!(!now.bodies.join("\n").contains("HIDDEN"));

    for q in ["start=later", "start=NOW", "start=", &format!("start=now&cursor={cur}")] {
        let r = ts.get(&format!("/api/v1/households/home/changes?{q}"), b(&w.member)).await;
        assert_eq!((r.code(), r.json.clone()), (400, json!({"error": "invalid start"})), "{q}");
    }
    let r = ts.get("/api/v1/households/home/changes?start=now&limit=0", b(&w.member)).await;
    assert_eq!((r.code(), r.json.clone()), (400, json!({"error": "invalid limit"})));
}

/// A page holds the next changes of every type together, in order, whatever its size.
#[tokio::test]
async fn pages_of_any_size_say_the_same() {
    let w = world();
    let ts = &w.ts;
    let mut gone = vec![];
    for n in 0..12 {
        let note = note(ts, &w.owner, "home", &format!("Note {n}"), if n % 3 == 0 { "private" } else { "household" }).await;
        item(ts, &w.owner, "home", &id(&note), "milk").await;
        gone.push(id(&note));
    }
    let (_, start, _) = ts.feed_from(b(&w.member), "home", 500, None).await;
    for i in [1, 4, 7] {
        assert_eq!(ts.delete(&format!("/api/v1/households/home/notes/{}", gone[i]), b(&w.owner)).await.code(), 204);
    }
    let tidy = |items: Vec<Value>| items.into_iter().map(|mut v| { v.as_object_mut().unwrap().remove("pos"); v }).collect::<Vec<_>>();
    for from in [None, Some(start)] {
        let (all, _, _) = ts.feed_from(b(&w.member), "home", 1000, from.clone()).await;
        assert!(all.len() > 3, "{}", all.len());
        let all = tidy(all);
        for limit in [1, 2, 3, 7, all.len(), all.len() + 1] {
            let (some, _, pages) = ts.feed_from(b(&w.member), "home", limit, from.clone()).await;
            assert_eq!(tidy(some), all, "pages of {limit}");
            assert_eq!(pages, all.len().div_ceil(limit), "pages of {limit}");
        }
    }
}
