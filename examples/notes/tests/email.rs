//! BACKEND §16 rule 15: a reset request always answers the same, sends at most 3 emails an hour
//! per address, and a used reset revokes everything. Ported from TimeStamp's
//! `TestInvP2MailResetAlwaysSame202AndCapsSends` and `TestInvP2MailResetConfirmRevokesEverything`.
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::testkit::{Resp, PASSWORD};

async fn reset(ts: &TestServer, body: Value) -> Resp {
    ts.send_public("POST", "/api/v1/auth/password-reset", &body, None).await
}

fn mails_to(ts: &TestServer, to: &str) -> Vec<String> {
    ts.mail.lock().unwrap().iter().filter(|m| m.to == to).map(|m| m.body.clone()).collect()
}

fn link_token(body: &str) -> String {
    body.split("#token=").nth(1).unwrap().split_whitespace().next().unwrap().to_string()
}

#[tokio::test]
async fn ts_TestInvP2MailResetAlwaysSame202AndCapsSends() {
    let w = world();
    let ts = &w.ts;
    ts.state.limiter.rate.set_per_minute(1000);
    // Rita may not reset by email; Max has an unverified address.
    ts.sql(|c| c.execute("UPDATE users SET email_reset_allowed = 0 WHERE username = 'rita'", []).unwrap());
    ts.sql(|c| c.execute("UPDATE users SET email_verified_utc = NULL WHERE username = 'max'", []).unwrap());
    let mut answers = std::collections::HashSet::new();
    for body in [
        json!({"email": "olive@mail.example"}),
        json!({"email": "OLIVE@Mail.Example "}),
        json!({"email": "nobody@mail.example"}),
        json!({"email": "rita@mail.example"}),
        json!({"email": "max@mail.example"}),
        json!({"email": "not an address"}),
        json!({"email": 5}),
        json!({}),
        json!({"username": "olive"}),
    ] {
        let r = reset(ts, body.clone()).await;
        assert_eq!(r.code(), 202, "{body}");
        answers.insert(r.body.clone());
    }
    let r = ts.send_with("POST", "/api/v1/auth/password-reset", &[("content-type", "application/json")], Some(b"{not json")).await;
    assert!(r.code() == 202 || r.code() == 403);
    assert_eq!(answers.len(), 1, "reset answers differ: {answers:?}");
    assert_eq!(mails_to(ts, "olive@mail.example").len(), 2);
    for who in ["nobody@mail.example", "rita@mail.example", "max@mail.example"] {
        assert!(mails_to(ts, who).is_empty(), "a reset mail went to {who}");
    }
    // At most 3 an hour per address, resets and verifications together.
    for _ in 0..5 {
        assert_eq!(reset(ts, json!({"email": "olive@mail.example"})).await.code(), 202);
    }
    assert_eq!(mails_to(ts, "olive@mail.example").len(), 3, "more than 3 mails in an hour");
    ts.advance(3601);
    assert_eq!(reset(ts, json!({"email": "olive@mail.example"})).await.code(), 202);
    assert_eq!(mails_to(ts, "olive@mail.example").len(), 4);
    // A verification mail counts against the same cap.
    let r = ts.patch("/api/v1/me/profile", b(&w.stranger), &json!({"email": "sam2@mail.example", "current_password": PASSWORD})).await;
    assert_eq!(r.code(), 200);
    for _ in 0..4 {
        reset(ts, json!({"email": "sam2@mail.example"})).await;
    }
    assert_eq!(mails_to(ts, "sam2@mail.example").len(), 1, "a pending address got reset mails");
    // The mail never names the account's other details.
    let m = mails_to(ts, "olive@mail.example").pop().unwrap();
    assert!(!m.contains(&w.owner.id) && !m.contains("olive"), "{m}");
}

#[tokio::test]
async fn ts_TestInvP2MailResetConfirmRevokesEverything() {
    let w = world();
    let ts = &w.ts;
    let s1 = ts.login_with_remember("olive").await;
    let dev = s1.cookie(&ts.state.cfg.device_cookie()).unwrap();
    let sess = s1.json["token"].as_str().unwrap().to_string();
    let (_, api) = ts.mint(&w.owner, "api", &["read"], &["*"], &["household"]);
    let (_, mcp) = ts.mint(&w.owner, "mcp", &["read"], &["*"], &["household"]);
    assert_eq!(reset(ts, json!({"email": "olive@mail.example"})).await.code(), 202);
    let token = link_token(&mails_to(ts, "olive@mail.example")[0]);
    // A bad or short password changes nothing.
    let r = ts.send_public("POST", "/api/v1/auth/password-reset/confirm", &json!({"token": token, "new_password": "short"}), None).await;
    assert_eq!(r.code(), 400);
    assert!(ts.works(&sess).await);
    let r = ts.send_public("POST", "/api/v1/auth/password-reset/confirm", &json!({"token": "made-up", "new_password": "a brand new password"}), None).await;
    assert_eq!(r.code(), 400);
    // Used: every session, token and device of the account is gone.
    let r = ts.send_public("POST", "/api/v1/auth/password-reset/confirm", &json!({"token": token, "new_password": "a brand new password"}), None).await;
    assert_eq!(r.code(), 200, "{}", String::from_utf8_lossy(&r.body));
    for (what, t) in [("a session", &sess), ("the first session", &w.owner.session), ("an api token", &api), ("an mcp token", &mcp)] {
        assert!(!ts.works(t).await, "{what} survives a password reset");
    }
    assert_eq!(ts.count(&format!("SELECT count(*) FROM trusted_devices WHERE user_id = '{}'", w.owner.id)), 0, "a trusted device survives a reset");
    let _ = dev;
    assert_eq!(ts.login("olive", PASSWORD, None, false).await.code(), 401);
    assert_eq!(ts.login("olive", "a brand new password", None, false).await.code(), 200);
    // Single use.
    let r = ts.send_public("POST", "/api/v1/auth/password-reset/confirm", &json!({"token": token, "new_password": "another new password"}), None).await;
    assert_eq!(r.code(), 400, "a reset link worked twice");
    // An hour later a link no longer works.
    ts.advance(3601);
    reset(ts, json!({"email": "olive@mail.example"})).await;
    let token = link_token(mails_to(ts, "olive@mail.example").last().unwrap());
    ts.advance(3601);
    let r = ts.send_public("POST", "/api/v1/auth/password-reset/confirm", &json!({"token": token, "new_password": "late new password"}), None).await;
    assert_eq!(r.code(), 400, "an expired reset link worked");
    // Other people are untouched.
    assert!(ts.works(&w.member.session).await);
}
