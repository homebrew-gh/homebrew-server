//! `Kind::Timestamp` (B §4 "Dates"): strict ISO 8601 UTC in, one sortable form out.
#![allow(non_snake_case)]

mod common;
use common::*;

#[tokio::test]
async fn TestInvTimestampsAreStrictAndSortable() {
    let w = world();
    let ts = &w.ts;
    for (sent, want) in [
        ("2026-12-20T05:00:00Z", "2026-12-20T05:00:00.000Z"),
        ("2026-12-20T05:00:00.5Z", "2026-12-20T05:00:00.500Z"),
        ("2024-02-29T23:59:59.123Z", "2024-02-29T23:59:59.123Z"),
    ] {
        let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "t", "remind_utc": sent})).await;
        assert_eq!(n["remind_utc"], want, "create {sent}");
        let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&n)), b(&w.owner), &json!({"expected_version": 1, "remind_utc": sent})).await;
        assert_eq!((r.code(), r.json["remind_utc"].as_str()), (200, Some(want)), "edit {sent}");
    }
    let before = ts.count("SELECT count(*) FROM notes");
    let n = ts.create(b(&w.owner), "home", "notes", json!({"title": "t"})).await;
    assert_eq!(n["remind_utc"], Value::Null);
    for bad in [
        json!("2026-12-20"), json!("2026-12-20T05:00:00"), json!("2026-12-20T05:00:00+00:00"), json!("2026-12-20T00:00:00-05:00"),
        json!("2026-12-20t05:00:00z"), json!("2026-12-20 05:00:00Z"), json!("2026-02-30T05:00:00Z"), json!("2026-12-20T24:00:00Z"),
        json!("2026-12-20T05:60:00Z"), json!("2026-12-20T05:00:60Z"), json!("2026-12-20T05:00:00.1234Z"), json!("2026-12-20T05:00:00.Z"),
        json!(" 2026-12-20T05:00:00Z"), json!(""), json!("soon"), json!(1766206800), json!(true), json!({}),
    ] {
        let r = ts.post("/api/v1/households/home/notes", b(&w.owner), &json!({"title": "t", "remind_utc": bad})).await;
        assert_eq!((r.code(), r.json.clone()), (400, json!({"error": "validation error: remind_utc"})), "create {bad}");
        let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&n)), b(&w.owner), &json!({"expected_version": 1, "remind_utc": bad})).await;
        assert_eq!((r.code(), r.json.clone()), (400, json!({"error": "validation error: remind_utc"})), "edit {bad}");
    }
    assert_eq!(ts.count("SELECT count(*) FROM notes"), before + 1);
}
