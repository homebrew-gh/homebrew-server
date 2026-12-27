//! Uploads (B §11).

mod common;
use common::*;

/// An upload of a file the server has, but damaged or cut short on disk, puts it right. One that is
/// whole isn't written again.
#[tokio::test]
async fn uploading_again_mends_a_damaged_file() {
    let w = world();
    let ts = &w.ts;
    let good = b"%PDF-1.4 a made-up page".to_vec();
    let send = || ts.send_bytes("POST", "/api/v1/households/home/files", b(&w.owner), Some(&good), Some("application/octet-stream"));
    let r = send().await;
    assert_eq!(r.code(), 201, "{}", String::from_utf8_lossy(&r.body));
    let sha = r.json["sha256"].as_str().unwrap().to_string();
    let path = ts.dir.path().join("files").join(&sha[0..2]).join(&sha[2..4]).join(&sha);
    let mut bad = good.clone();
    bad[9] ^= 1;
    for (what, bytes) in [("changed", Some(&bad[..])), ("cut short", Some(&good[..5])), ("empty", Some(&[][..])), ("gone", None)] {
        std::fs::remove_file(&path).unwrap();
        if let Some(x) = bytes {
            std::fs::write(&path, x).unwrap();
        }
        let r = send().await;
        assert_eq!((r.code(), r.json["sha256"].as_str()), (200, Some(sha.as_str())), "{what}");
        assert_eq!(std::fs::read(&path).unwrap(), good, "{what}");
    }
    let before = std::fs::metadata(&path).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert_eq!(send().await.code(), 200);
    assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), before, "a whole file was written again");
}
