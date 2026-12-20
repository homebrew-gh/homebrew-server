//! BACKEND §16 rule 1, hidden is the same as missing, and rule 5, validate before writing.
//! Ported from TimeStamp's `inv_priv_sweep_test.go`, `inv_priv_validation_test.go` and
//! `TestInvAuthR4MalformedJSONHidesGoTypes`.
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::routes::Access;
use homebrew_server::testkit::{fill, hidden_equals_missing_sweep, HiddenWorld};

async fn hidden_world(w: &World) -> HiddenWorld {
    let ts = &w.ts;
    let pn = note(ts, &w.owner, "home", "SECRET owner note", "private").await;
    let pi = item(ts, &w.owner, "home", &id(&pn), "SECRET owner item").await;
    let an = note(ts, &w.stranger, "away", "SECRET away note", "household").await;
    let ai = item(ts, &w.stranger, "away", &id(&an), "SECRET away item").await;
    HiddenWorld {
        slug: "home".into(),
        other_slug: "away".into(),
        viewer: w.member.clone(),
        owner: w.owner.clone(),
        admin: w.admin.clone(),
        hidden: vec![("note", "notes", id(&pn), id(&an)), ("item", "items", id(&pi), id(&ai))],
    }
}

#[tokio::test]
async fn ts_TestInvPrivHiddenEqualsMissingSweep() {
    let w = world();
    let hw = hidden_world(&w).await;
    let ts = &w.ts;
    // A soft-deleted household note is hidden from everyone but the trash.
    let gone = note(ts, &w.owner, "home", "SECRET deleted", "household").await;
    assert_eq!(ts.delete(&format!("/api/v1/households/home/notes/{}", id(&gone)), b(&w.owner)).await.code(), 204);
    let mut n = hidden_equals_missing_sweep(ts, &hw).await;
    let hw2 = HiddenWorld { hidden: vec![("note", "notes", id(&gone), hw.hidden[0].3.clone())], ..hidden_world(&w).await };
    n += hidden_equals_missing_sweep(ts, &hw2).await;

    // Another person's draft answers like a missing one.
    let r = ts.post("/api/v1/households/home/drafts", b(&w.owner), &json!({"record_type": "note", "content": {"title": "SECRET draft"}})).await;
    assert_eq!(r.code(), 201, "{}", String::from_utf8_lossy(&r.body));
    let did = id(&r.json);
    let missing = homebrew_server::util::new_id();
    for (m, suffix, body) in [("PUT", "", Some(json!({"content": {"title": "x"}}))), ("DELETE", "", None), ("POST", "/done", Some(json!({})))] {
        let a = ts.send(m, &format!("/api/v1/households/home/drafts/{did}{suffix}"), b(&w.member), body.as_ref()).await;
        let z = ts.send(m, &format!("/api/v1/households/home/drafts/{missing}{suffix}"), b(&w.member), body.as_ref()).await;
        assert_eq!((a.code(), &a.body), (z.code(), &z.body), "{m} draft{suffix}: another person's draft differs from a missing one");
        assert_eq!(a.code(), 404);
        n += 1;
    }
    // Nothing the viewer got named the hidden text (rule 2 for lists and search).
    for path in ["/api/v1/households/home/notes?include_archived=true", "/api/v1/households/home/items", "/api/v1/households/home/search?q=SECRET", "/api/v1/households/home/drafts"] {
        let r = ts.get(path, b(&w.member)).await;
        assert_eq!(r.code(), 200, "{path}");
        assert!(!String::from_utf8_lossy(&r.body).contains("SECRET"), "{path} shows hidden text");
        n += 1;
    }
    // Floor (rule 19).
    assert!(n >= 150, "the sweep made only {n} comparisons");
}

/// Routes the sweep doesn't drive, each with why it can never touch a hidden record.
const EXCLUDED: &[(&str, &str)] = &[
    ("/api/v1/households/{slug}/members/{user_id}", "household membership: the auth suite covers owner-only changes"),
    ("/api/v1/households/{slug}/invitations/{id}", "invitations: owner-only, the auth suite covers them"),
    ("/api/v1/auth/tokens/{id}", "the caller's own tokens, auth suite"),
    ("/api/v1/me/devices/{id}", "the caller's own trusted devices, auth suite"),
    ("/api/v1/me/nostr-keys/{pubkey}", "the caller's own keys, auth suite"),
    ("/api/v1/me/notifications/channels/{id}", "the caller's own channels, secrets suite"),
    ("/api/v1/me/notifications/channels/{id}/test", "the caller's own channels, secrets suite"),
    ("/api/v1/me/notifications/channels/{id}/verify", "the caller's own channels, secrets suite"),
    ("/api/v1/me/peer-tokens/{id}", "the caller's own peer tokens"),
    ("/api/v1/admin/credentials/{id}", "server credentials, admin only"),
    ("/api/v1/auth/device/approve", "device pairing, auth suite"),
];

#[tokio::test]
async fn ts_TestInvPrivSweepCoversEveryRoute() {
    let w = world();
    let ts = &w.ts;
    assert!(ts.routes.len() >= 60, "the route table has only {} routes; is it complete?", ts.routes.len());
    let mut uncovered = vec![];
    let mut driven = 0;
    for e in &ts.routes {
        let p = e.path.as_str();
        let params = p.matches('{').count() - p.matches("{slug}").count();
        if params == 0 {
            continue;
        }
        let by_sweep = ["/notes/{id}", "/items/{id}", "{ref}", "/drafts/{id}"].iter().any(|k| p.contains(k));
        if by_sweep {
            driven += 1;
            continue;
        }
        if !EXCLUDED.iter().any(|(x, _)| *x == p) {
            uncovered.push(format!("{} {p}", e.method));
        }
    }
    assert!(uncovered.is_empty(), "routes with an id that the hidden==missing sweep neither drives nor excludes: {uncovered:?}");
    assert!(driven >= 14, "the sweep drives only {driven} routes");
    // Every exclusion names a real route.
    for (x, _) in EXCLUDED {
        assert!(ts.routes.iter().any(|e| e.path == *x) || x.contains("approve"), "stale exclusion {x}");
    }
}

#[tokio::test]
async fn ts_TestInvAuthR4MalformedJSONHidesGoTypes() {
    let w = world();
    let ts = &w.ts;
    let n = note(ts, &w.owner, "home", "n", "household").await;
    let leak = |s: &str| ["invalid type", "expected value", "expected `", "at line", "column ", "serde", "::", "missing field", "Error(", "trailing characters", "EOF while"].iter().find(|x| s.contains(*x)).map(|x| x.to_string());
    let mut sent = 0;
    for e in &ts.routes {
        if e.method == "GET" || e.path.ends_with("/logout") {
            continue;
        }
        let path = fill(&e.path, &[("slug", "home"), ("id", &id(&n)), ("ref", &rref(&n))]);
        let cred = match e.access {
            Access::Public | Access::PublicCookieWrite => Cred::None,
            Access::Admin => Cred::Cookie(&w.admin.session),
            _ => Cred::Cookie(&w.owner.session),
        };
        let cred = if matches!(e.access, Access::Public | Access::PublicCookieWrite) { Cred::Cookie("none") } else { cred };
        for body in [&b"[]"[..], b"\"str\"", b"{\"a\":", b"{\"title\": 5, \"expected_version\": \"x\", \"refs\": {}, \"username\": []}", b"\xff\xfe"] {
            let r = ts.send_bytes(e.method.as_str(), &path, cred, Some(body), Some("application/json")).await;
            let text = String::from_utf8_lossy(&r.body).to_string();
            if let Some(l) = leak(&text) {
                panic!("{} {} answered {} naming {l:?}: {text}", e.method, e.path, r.code());
            }
            assert!(r.code() < 500, "{} {} answered {} to a malformed body", e.method, e.path, r.code());
            sent += 1;
        }
    }
    assert!(sent >= 150, "only {sent} malformed requests were sent");
}

/// Rule 5: an invalid write is refused before anything is written, on every write path.
#[tokio::test]
async fn ts_TestInvPrivInvalidInputRejectedWithoutDiskChanges() {
    let w = world();
    let ts = &w.ts;
    let n = note(ts, &w.owner, "home", "keep", "household").await;
    let i = item(ts, &w.owner, "home", &id(&n), "keep item").await;
    let snapshot = || {
        ts.sql(|c| {
            let mut out = vec![];
            for t in ["notes", "items", "record_links", "record_removals", "drafts", "server_meta", "files"] {
                let mut st = c.prepare(&format!("SELECT * FROM {t} ORDER BY 1")).unwrap();
                let cols = st.column_count();
                let rows: Vec<String> = st
                    .query_map([], |r| Ok((0..cols).map(|k| format!("{:?}", r.get_ref(k).unwrap())).collect::<Vec<_>>().join("|")))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                out.push(format!("{t}:{}", rows.join("\n")));
            }
            out.join("\n--\n")
        })
    };
    let before = snapshot();
    let np = format!("/api/v1/households/home/notes/{}", id(&n));
    let ip = format!("/api/v1/households/home/items/{}", id(&i));
    let long = "x".repeat(201);
    let cases: Vec<(&str, String, Value)> = vec![
        ("POST", "/api/v1/households/home/notes".into(), json!({})),
        ("POST", "/api/v1/households/home/notes".into(), json!({"title": ""})),
        ("POST", "/api/v1/households/home/notes".into(), json!({"title": long})),
        ("POST", "/api/v1/households/home/notes".into(), json!({"title": "a\u{0007}b"})),
        ("POST", "/api/v1/households/home/notes".into(), json!({"title": "ok", "visibility": "public"})),
        ("POST", "/api/v1/households/home/notes".into(), json!({"title": "ok", "pinned": "yes"})),
        ("POST", "/api/v1/households/home/notes".into(), json!({"title": "ok", "tags": "notalist"})),
        ("POST", "/api/v1/households/home/notes".into(), json!({"title": "ok", "related_note_id": homebrew_server::util::new_id()})),
        ("POST", "/api/v1/households/home/notes".into(), json!({"title": "ok", "links": [{"ref": format!("notes:note:{}", homebrew_server::util::new_id())}]})),
        ("POST", "/api/v1/households/home/notes".into(), json!({"title": "ok", "links": "x"})),
        ("POST", "/api/v1/households/home/items".into(), json!({"text": "orphan"})),
        ("POST", "/api/v1/households/home/items".into(), json!({"text": "bad parent", "note_id": homebrew_server::util::new_id()})),
        ("POST", "/api/v1/households/home/items".into(), json!({"text": "bad pos", "note_id": id(&n), "position": -1})),
        ("PATCH", np.clone(), json!({"expected_version": 1, "title": ""})),
        ("PATCH", np.clone(), json!({"expected_version": 9, "title": "stale"})),
        ("PATCH", np.clone(), json!({"title": "no version"})),
        ("PATCH", np.clone(), json!({"expected_version": 1, "id": homebrew_server::util::new_id()})),
        ("PATCH", np.clone(), json!({"expected_version": 1, "visibility": "nobody"})),
        ("PATCH", ip.clone(), json!({"expected_version": 1, "note_id": homebrew_server::util::new_id()})),
        ("PATCH", ip.clone(), json!({"expected_version": 1, "visibility": "private"})),
        ("POST", format!("{np}/links"), json!({"ref": "bad ref"})),
        ("POST", format!("{np}/links"), json!({"ref": format!("notes:note:{}", id(&n))})),
        ("POST", "/api/v1/households/home/drafts".into(), json!({"record_type": "nosuchtype", "content": {}})),
        ("POST", "/api/v1/households/home/drafts".into(), json!({"record_type": "note", "target_id": homebrew_server::util::new_id(), "content": {}})),
    ];
    let mut refused = 0;
    for (m, p, body) in &cases {
        let r = ts.send(m, p, b(&w.owner), Some(body)).await;
        assert!((400..500).contains(&r.code()), "{m} {p} {body} -> {} {}", r.code(), String::from_utf8_lossy(&r.body));
        refused += 1;
        assert_eq!(snapshot(), before, "{m} {p} {body} changed the database although it was refused");
    }
    assert_eq!(refused, cases.len());
}
