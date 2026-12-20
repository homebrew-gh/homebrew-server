mod common;
use common::*;

#[tokio::test]
async fn notes_app_round_trip() {
    let w = world();
    let ts = &w.ts;
    let r = ts.get("/api/v1/health", Cred::None).await;
    assert_eq!(r.code(), 200);
    let n = note(ts, &w.owner, "home", "Groceries", "household").await;
    assert_eq!(n["title"], "Groceries");
    assert_eq!(n["visibility"], "household");
    let i = item(ts, &w.member, "home", &id(&n), "milk").await;
    assert_eq!(i["owner"], n["owner"]);
    let l = ts.get("/api/v1/households/home/notes", b(&w.member)).await;
    assert_eq!(l.code(), 200, "{}", String::from_utf8_lossy(&l.body));
    assert_eq!(l.json["notes"].as_array().unwrap().len(), 1);
    let (items, _, _) = ts.feed_all(b(&w.reader), "home", 500).await;
    assert_eq!(items.len(), 2, "{items:?}");
}
