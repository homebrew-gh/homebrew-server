//! BACKEND §16 rule 10: one password limiter, everywhere, that can't be dodged or turned against
//! the owner. Ported from the tests TimeStamp's INVARIANTS rule 17 lists. Names starting with
//! `ts_TestInvAuthDrill` are slow and need `--features drills`.
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::testkit::{Resp, PASSWORD, PUBLIC_URL};
use std::net::IpAddr;
use std::sync::Arc;

const WRONG: &str = "wrong wrong wrong";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn device(ts: &TestServer, r: &Resp) -> String {
    r.cookie(&ts.state.cfg.device_cookie()).expect("a trusted-device cookie")
}

/// `n` logins at once from `from`; the status codes.
async fn burst(w: &Arc<World>, n: usize, from: IpAddr, ident: &str, pw: &str) -> Vec<u16> {
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..n {
        let w = w.clone();
        let (ident, pw) = (ident.to_string(), pw.to_string());
        set.spawn(async move { w.ts.login_from(from, &ident, &pw, None).await.code() });
    }
    let mut out = vec![];
    while let Some(r) = set.join_next().await {
        out.push(r.unwrap());
    }
    out
}

fn tally(codes: &[u16], c: u16) -> usize {
    codes.iter().filter(|x| **x == c).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn ts_TestInvAuthLoginFailuresReservedAtomically() {
    let w = Arc::new(world());
    w.ts.state.limiter.set_password_limits(5, 1000, 5);
    let codes = burst(&w, 40, ip("198.51.100.7"), "olive", WRONG).await;
    assert_eq!(tally(&codes, 401), 5, "{} guesses reached the password check at once, the limit is 5: {codes:?}", tally(&codes, 401));
    assert_eq!(tally(&codes, 429), 35);
    // The right password from the same address is refused too: no oracle.
    assert_eq!(w.ts.login_from(ip("198.51.100.7"), "olive", PASSWORD, None).await.code(), 429);
    // A success gives its reservation back.
    w.ts.state.limiter.set_password_limits(2, 1000, 5);
    for _ in 0..5 {
        assert_eq!(w.ts.login_from(ip("198.51.100.8"), "olive", PASSWORD, None).await.code(), 200);
    }
}

#[tokio::test]
async fn ts_TestInvAuthLoginUsernameAndEmailShareOneBucket() {
    let w = world();
    let ts = &w.ts;
    ts.state.limiter.set_password_limits(1000, 4, 5);
    for (i, ident) in ["olive", "olive@mail.example", "OLIVE", " Olive@Mail.Example "].iter().enumerate() {
        let r = ts.login_from(ip(&format!("198.51.100.{}", 10 + i)), ident, WRONG, None).await;
        assert_eq!(r.code(), 401, "{ident}");
    }
    for ident in ["olive", "olive@mail.example"] {
        let r = ts.login_from(ip("198.51.100.99"), ident, PASSWORD, None).await;
        assert_eq!(r.code(), 429, "{ident} has its own bucket");
    }
    // Another account is untouched.
    assert_eq!(ts.login_from(ip("198.51.100.99"), "max", PASSWORD, None).await.code(), 200);
    // A made-up name answers like a wrong password, and has a ceiling too.
    for _ in 0..4 {
        assert_eq!(ts.login_from(ip("198.51.100.50"), "nobody", WRONG, None).await.code(), 401);
    }
    assert_eq!(ts.login_from(ip("198.51.100.51"), "nobody", WRONG, None).await.code(), 429);
}

#[tokio::test]
async fn ts_TestInvAuthCorrectPasswordFromOtherIPNotLockedOut() {
    let w = world();
    let ts = &w.ts;
    ts.state.limiter.set_password_limits(3, 1000, 5);
    for _ in 0..3 {
        ts.login_from(ip("203.0.113.66"), "olive", WRONG, None).await;
    }
    assert_eq!(ts.login_from(ip("203.0.113.66"), "olive", PASSWORD, None).await.code(), 429);
    assert_eq!(ts.login_from(ip("192.0.2.1"), "olive", PASSWORD, None).await.code(), 200, "the owner is locked out by someone else's address");
    // IPv6: the same /64 is one address, another /64 isn't.
    for _ in 0..3 {
        ts.login_from(ip("2001:db8:1:2::1"), "olive", WRONG, None).await;
    }
    assert_eq!(ts.login_from(ip("2001:db8:1:2:ffff::9"), "olive", PASSWORD, None).await.code(), 429, "a new address in the same /64 dodged the limit");
    assert_eq!(ts.login_from(ip("2001:db8:1:3::1"), "olive", PASSWORD, None).await.code(), 200);
    // An IPv4-mapped IPv6 peer is its IPv4 address.
    assert_eq!(ts.login_from(ip("::ffff:203.0.113.66"), "olive", PASSWORD, None).await.code(), 429);
}

#[tokio::test]
async fn ts_TestInvAuthNostrJunkNamingVictimDoesNotLockOut() {
    let w = world();
    let ts = &w.ts;
    ts.state.limiter.set_password_limits(3, 3, 3);
    ts.set_peer(ip("203.0.113.66"));
    let victim = w.owner.pubkey();
    let attacker = nostr::Keys::generate();
    for i in 0..20 {
        // Events that name the victim's key but fail: bad signature, no challenge, wrong key.
        let ev = ts.nip98_with(&attacker, "POST", &format!("{PUBLIC_URL}/api/v1/auth/nostr/verify"), None, Some("junk"), ts.state.clock.unix());
        let mut j: Value = serde_json::from_str(&nostr::JsonUtil::as_json(&ev)).unwrap();
        if i % 2 == 0 {
            j["pubkey"] = json!(victim);
        }
        let r = ts.send_public("POST", "/api/v1/auth/nostr/verify", &json!({"event": j}), None).await;
        assert!(r.code() == 401 || r.code() == 429, "{}", r.code());
    }
    ts.set_peer(ip("192.0.2.5"));
    assert_eq!(ts.login("olive", PASSWORD, None, false).await.code(), 200, "junk Nostr sign-ins locked the password out");
    assert_eq!(ts.sign_in(&w.owner.keys).await.code(), 200, "junk Nostr sign-ins locked the key out");
}

#[tokio::test]
async fn ts_TestInvAuthForwardedForHandling() {
    // Without a trusted proxy, X-Forwarded-For is ignored: it can't spread one client's guesses.
    let w = world();
    let ts = &w.ts;
    ts.state.limiter.set_password_limits(3, 1000, 5);
    let login = |xff: String| {
        let body = json!({"username": "olive", "password": WRONG}).to_string();
        async move { ts.send_with("POST", "/api/v1/auth/login", &[("content-type", "application/json"), ("origin", homebrew_server::testkit::ORIGIN), ("x-forwarded-for", &xff)], Some(body.as_bytes())).await.code() }
    };
    ts.set_peer(ip("203.0.113.66"));
    let codes: Vec<u16> = futures_lite(vec![login("1.1.1.1".into()), login("2.2.2.2".into()), login("3.3.3.3".into()), login("4.4.4.4".into())]).await;
    assert_eq!(codes, vec![401, 401, 401, 429], "an untrusted X-Forwarded-For moved the limit");

    // Behind a trusted proxy the client address is the last untrusted one, over every header line.
    let ts = TestServer::with_config(notes::app(), |c| c.trusted_proxies = homebrew_server::config::parse_nets("10.0.0.0/8").unwrap());
    let olive = ts.person("olive", false);
    let _ = olive;
    ts.state.limiter.set_password_limits(2, 1000, 5);
    ts.set_peer(ip("10.0.0.2"));
    let body = json!({"username": "olive", "password": WRONG}).to_string();
    let send = |lines: Vec<&'static str>| {
        let body = body.clone();
        let ts = &ts;
        async move {
            let mut h: Vec<(&str, &str)> = vec![("content-type", "application/json"), ("origin", homebrew_server::testkit::ORIGIN)];
            for l in &lines {
                h.push(("x-forwarded-for", l));
            }
            ts.send_with("POST", "/api/v1/auth/login", &h, Some(body.as_bytes())).await.code()
        }
    };
    // The attacker forges a leading entry; the proxy appends the real one.
    assert_eq!(send(vec!["9.9.9.1, 198.51.100.1"]).await, 401);
    assert_eq!(send(vec!["9.9.9.2", "198.51.100.1"]).await, 401);
    assert_eq!(send(vec!["9.9.9.3, 198.51.100.1, 10.0.0.9"]).await, 429, "a forged first entry or a second header line dodged the limit");
    // Another real client behind the proxy is not affected.
    assert_eq!(send(vec!["198.51.100.2"]).await, 401);
    // The proxy itself, with no header, is its own address.
    assert_eq!(send(vec![]).await, 401);
}

/// Run futures one after another (order matters for the expected codes).
async fn futures_lite<F: std::future::Future<Output = u16>>(fs: Vec<F>) -> Vec<u16> {
    let mut out = vec![];
    for f in fs {
        out.push(f.await);
    }
    out
}

#[tokio::test]
async fn ts_TestInvAuthLimiterForgetsExpiredKeys() {
    let w = world();
    let ts = &w.ts;
    ts.state.limiter.set_password_limits(2, 1000, 5);
    for i in 0..30 {
        ts.login_from(ip(&format!("198.51.100.{i}")), "olive", WRONG, None).await;
    }
    let held = ts.state.limiter.failure_buckets();
    assert!(held >= 31, "{held}");
    ts.login_from(ip("198.51.100.0"), "olive", WRONG, None).await;
    assert_eq!(ts.login_from(ip("198.51.100.0"), "olive", PASSWORD, None).await.code(), 429);
    // After the windows pass the buckets go, and the address may try again.
    ts.advance(3601);
    ts.state.limiter.sweep(ts.state.clock.unix());
    assert_eq!(ts.state.limiter.failure_buckets(), 0);
    assert_eq!(ts.login_from(ip("198.51.100.0"), "olive", PASSWORD, None).await.code(), 200);
    // The daily cleanup sweeps too.
    for i in 0..5 {
        ts.login_from(ip(&format!("198.51.100.{i}")), "olive", WRONG, None).await;
    }
    ts.advance(3601);
    ts.enqueue("cleanup", json!({}));
    ts.run_jobs().await;
    assert_eq!(ts.state.limiter.failure_buckets(), 0);
}

#[tokio::test]
async fn ts_TestInvAuthNostrSignInStillRateLimitedPerIP() {
    let w = world();
    let ts = &w.ts;
    ts.state.limiter.rate.set_per_minute(10);
    ts.set_peer(ip("203.0.113.66"));
    let mut codes = vec![];
    for _ in 0..15 {
        codes.push(ts.post("/api/v1/auth/nostr/challenge", Cred::None, &json!({})).await.code());
    }
    assert_eq!(tally(&codes, 200), 10);
    assert_eq!(tally(&codes, 429), 5);
    let ev = json!({"event": {"kind": 27235}});
    let mut codes = vec![];
    for _ in 0..15 {
        codes.push(ts.send_public("POST", "/api/v1/auth/nostr/verify", &ev, None).await.code());
    }
    assert_eq!(tally(&codes, 429), 5, "verify is not rate-limited: {codes:?}");
    // Another address is not.
    ts.set_peer(ip("192.0.2.5"));
    assert_eq!(ts.sign_in(&w.owner.keys).await.code(), 200);
    // A minute later the address may try again.
    ts.set_peer(ip("203.0.113.66"));
    ts.advance(61);
    assert_eq!(ts.post("/api/v1/auth/nostr/challenge", Cred::None, &json!({})).await.code(), 200);
}

#[tokio::test]
async fn ts_TestInvAuthR4FailureBucketsSurviveFlood() {
    let w = world();
    let ts = &w.ts;
    ts.state.limiter.set_password_limits(3, 1000, 5);
    for _ in 0..3 {
        ts.login_from(ip("203.0.113.66"), "olive", WRONG, None).await;
    }
    // A flood of other addresses' failures and requests.
    let now = ts.state.clock.unix();
    for i in 0..50_000u32 {
        let a = IpAddr::from([10, (i >> 16) as u8, (i >> 8) as u8, i as u8]);
        let _ = ts.state.limiter.reserve(a, &format!("ident:x{i}"), None, now);
        ts.state.limiter.rate.allow(&format!("login:{a}"), now);
    }
    assert_eq!(ts.login_from(ip("203.0.113.66"), "olive", PASSWORD, None).await.code(), 429, "a flood evicted a live failure bucket");
}

#[tokio::test]
async fn ts_TestInvAuthR4StepUpPasswordFailuresAreLimited() {
    let w = world();
    let ts = &w.ts;
    ts.state.limiter.set_password_limits(3, 1000, 5);
    ts.set_peer(ip("203.0.113.66"));
    for _ in 0..3 {
        let r = ts.patch("/api/v1/me/profile", b(&w.owner), &json!({"email_reset_allowed": false, "current_password": WRONG})).await;
        assert_eq!(r.code(), 403);
    }
    let r = ts.patch("/api/v1/me/profile", b(&w.owner), &json!({"email_reset_allowed": false, "current_password": PASSWORD})).await;
    assert_eq!(r.code(), 429, "a step-up password check skipped the limiter");
    assert_eq!(ts.login("olive", PASSWORD, None, false).await.code(), 429, "step-up and login don't share the limiter");
    assert_eq!(ts.count("SELECT count(*) FROM users WHERE email_reset_allowed = 0"), 0);
}

#[tokio::test]
async fn ts_TestInvAuthR4DeviceTokenIsRandomAndHashed() {
    let w = world();
    let ts = &w.ts;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..5 {
        let d = device(ts, &ts.login("olive", PASSWORD, None, true).await);
        assert!(d.len() >= 40, "a short device token: {d}");
        assert!(seen.insert(d.clone()), "a device token repeated");
        let raw = ts.count(&format!("SELECT count(*) FROM trusted_devices WHERE token_hash = '{d}' OR id = '{d}'"));
        assert_eq!(raw, 0, "the device token is stored as is");
        let hashed = ts.count(&format!("SELECT count(*) FROM trusted_devices WHERE token_hash = '{}'", homebrew_server::util::secret_hash(&d)));
        assert_eq!(hashed, 1);
    }
}

#[tokio::test]
async fn ts_TestInvAuthR4DeviceExpiresServerSide() {
    let w = world();
    let ts = &w.ts;
    let d = device(ts, &ts.login_with_remember("olive").await);
    ts.state.limiter.set_password_limits(1, 1000, 5);
    ts.login_from(ip("203.0.113.66"), "olive", WRONG, None).await;
    assert_eq!(ts.login_from(ip("203.0.113.66"), "olive", PASSWORD, Some(&d)).await.code(), 200);
    ts.advance(181 * 86400);
    ts.login_from(ip("203.0.113.66"), "olive", WRONG, None).await;
    assert_eq!(ts.login_from(ip("203.0.113.66"), "olive", PASSWORD, Some(&d)).await.code(), 429, "an expired device still lifts the limits");
}

#[tokio::test]
async fn ts_TestInvAuthR4DeviceCapIsTen() {
    let w = world();
    let ts = &w.ts;
    let mut devs = vec![];
    for _ in 0..12 {
        devs.push(device(ts, &ts.login_with_remember("olive").await));
        ts.advance(2);
    }
    assert_eq!(ts.count(&format!("SELECT count(*) FROM trusted_devices WHERE user_id = '{}'", w.owner.id)), 10);
    let live = |d: &str| ts.count(&format!("SELECT count(*) FROM trusted_devices WHERE token_hash = '{}'", homebrew_server::util::secret_hash(d))) == 1;
    assert!(!live(&devs[0]) && !live(&devs[1]), "the oldest devices were kept");
    assert!(devs[2..].iter().all(|d| live(d)));
}

#[tokio::test]
async fn ts_TestInvAuthR4DeviceNeverAuthenticatesAlone() {
    let w = world();
    let ts = &w.ts;
    let d = device(ts, &ts.login_with_remember("olive").await);
    let ck = format!("{}={d}", ts.state.cfg.device_cookie());
    assert_eq!(ts.send_with("GET", "/api/v1/households", &[("cookie", &ck)], None).await.code(), 401);
    assert_eq!(ts.send_with("GET", "/api/v1/me/profile", &[("cookie", &ck)], None).await.code(), 401);
    assert_eq!(ts.get("/api/v1/households", Cred::Bearer(&d)).await.code(), 401);
    let ck2 = format!("{}={d}", ts.state.cfg.session_cookie());
    assert_eq!(ts.send_with("GET", "/api/v1/households", &[("cookie", &ck2)], None).await.code(), 401);
    assert_eq!(ts.login("olive", WRONG, Some(&d), false).await.code(), 401);
    assert_eq!(ts.send_public("POST", "/api/v1/auth/login", &json!({"username": "olive", "bearer": true}), Some(&d)).await.code(), 401);
}

#[tokio::test]
async fn ts_TestInvAuthR4DeviceOnlyForItsOwnAccount() {
    let w = world();
    let ts = &w.ts;
    let d = device(ts, &ts.login_with_remember("olive").await);
    ts.state.limiter.set_password_limits(1, 1000, 5);
    ts.login_from(ip("203.0.113.66"), "max", WRONG, None).await;
    assert_eq!(ts.login_from(ip("203.0.113.66"), "max", PASSWORD, Some(&d)).await.code(), 429, "olive's device lifted the limits for max");
    assert_eq!(ts.login_from(ip("203.0.113.66"), "olive", PASSWORD, Some(&d)).await.code(), 200);
}

#[tokio::test]
async fn ts_TestInvAuthR4DeviceOwnFailureLimit() {
    let w = world();
    let ts = &w.ts;
    let d = device(ts, &ts.login_with_remember("olive").await);
    ts.state.limiter.set_password_limits(1, 1000, 3);
    ts.login_from(ip("203.0.113.66"), "olive", WRONG, None).await;
    for _ in 0..3 {
        assert_eq!(ts.login_from(ip("203.0.113.66"), "olive", WRONG, Some(&d)).await.code(), 401);
    }
    assert_eq!(ts.login_from(ip("203.0.113.66"), "olive", PASSWORD, Some(&d)).await.code(), 429, "a device's own failures are unlimited");
    assert_eq!(ts.count(&format!("SELECT count(*) FROM trusted_devices WHERE token_hash = '{}'", homebrew_server::util::secret_hash(&d))), 0, "an exhausted device was not revoked");
}

#[tokio::test]
async fn ts_TestInvAuthR4ValidDeviceNotBlockedByNeighbours() {
    let w = world();
    let ts = &w.ts;
    let d = device(ts, &ts.login_with_remember("olive").await);
    ts.state.limiter.set_password_limits(3, 3, 3);
    for i in 0..3 {
        ts.login_from(ip(&format!("203.0.113.{}", 66 + i)), "olive", WRONG, None).await;
    }
    for _ in 0..3 {
        ts.login_from(ip("203.0.113.66"), "olive", WRONG, None).await;
    }
    assert_eq!(ts.login_from(ip("203.0.113.66"), "olive", PASSWORD, None).await.code(), 429);
    assert_eq!(ts.login_from(ip("203.0.113.66"), "olive", PASSWORD, Some(&d)).await.code(), 200, "the owner's device is blocked by a neighbour's guesses");
    assert_eq!(ts.login_from(ip("203.0.113.66"), "olive", PASSWORD, Some(&d)).await.code(), 200);
    // And Nostr sign-in is never blocked by password guesses.
    ts.set_peer(ip("203.0.113.66"));
    assert_eq!(ts.sign_in(&w.owner.keys).await.code(), 200);
}

#[tokio::test]
async fn ts_TestInvAuthR4DevicesRoutes() {
    let w = world();
    let ts = &w.ts;
    let r = ts.login_with_remember("olive").await;
    let d = device(ts, &r);
    let s = r.json["token"].as_str().unwrap().to_string();
    let l = ts.get("/api/v1/me/devices", Cred::Bearer(&s)).await;
    assert_eq!(l.code(), 200);
    let list = l.json["devices"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    for k in ["id", "label", "created_utc", "last_used_utc", "expires_utc"] {
        assert!(list[0].get(k).is_some(), "{k}");
    }
    let text = String::from_utf8_lossy(&l.body);
    assert!(!text.contains(&d) && !text.contains(&homebrew_server::util::secret_hash(&d)), "the device list shows the token");
    // Only people manage devices.
    let (_, api) = ts.mint(&w.owner, "api", &["read", "write"], &["*"], &["household"]);
    assert_eq!(ts.get("/api/v1/me/devices", Cred::Bearer(&api)).await.code(), 401);
    let id = list[0]["id"].as_str().unwrap();
    assert_eq!(ts.delete(&format!("/api/v1/me/devices/{id}"), Cred::Bearer(&api)).await.code(), 401);
    assert_eq!(ts.delete(&format!("/api/v1/me/devices/{id}"), Cred::Bearer(&s)).await.code(), 204);
    assert_eq!(ts.get("/api/v1/me/devices", Cred::Bearer(&s)).await.json["devices"], json!([]));
}

// ---- Drills ----

#[cfg(feature = "drills")]
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn ts_TestInvAuthDrillPerAccountCeilingAcrossManyIPs() {
    let w = Arc::new(world());
    let ts = &w.ts;
    let d = device(ts, &ts.login_with_remember("olive").await);
    let mut codes = vec![];
    for i in 0..60u8 {
        codes.push(ts.login_from(IpAddr::from([198, 18, i, 1]), "olive", WRONG, None).await.code());
    }
    assert_eq!(tally(&codes, 401), 50, "the per-account ceiling at defaults is 50: {codes:?}");
    assert_eq!(ts.login_from(ip("192.0.2.200"), "olive", PASSWORD, None).await.code(), 429);
    assert_eq!(ts.login_from(ip("192.0.2.200"), "olive", PASSWORD, Some(&d)).await.code(), 200, "the owner's device is locked out by the ceiling");
    ts.set_peer(ip("192.0.2.200"));
    assert_eq!(ts.sign_in(&w.owner.keys).await.code(), 200);
}

#[cfg(feature = "drills")]
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn ts_TestInvAuthDrillConcurrentGuessesDefaultLimits() {
    let w = Arc::new(world());
    let codes = burst(&w, 60, ip("198.51.100.77"), "olive", WRONG).await;
    assert_eq!(tally(&codes, 401), 20, "the per-address limit at defaults is 20: {codes:?}");
    assert_eq!(tally(&codes, 429), 40);
}

#[cfg(feature = "drills")]
#[tokio::test]
async fn ts_TestInvAuthDrillLimiterCostDoesNotGrowWithKeys() {
    use homebrew_server::auth::limiter::RateMap;
    let now = 1_000_000;
    let time = |m: &RateMap, base: u32| {
        let t = std::time::Instant::now();
        for i in 0..2000u32 {
            m.allow(&format!("k{}", base + i), now);
        }
        t.elapsed()
    };
    let small = RateMap::new(32_768, 60);
    let few = time(&small, 0);
    let full = RateMap::new(32_768, 60);
    for i in 0..32_768u32 {
        assert!(full.allow(&format!("fill{i}"), now));
    }
    assert_eq!(full.len(), 32_768);
    let flooded = time(&full, 1_000_000);
    assert!(flooded < few * 20 + std::time::Duration::from_millis(50), "2000 new keys on a full map took {flooded:?}, on an empty one {few:?}");
    assert_eq!(full.len(), 32_768, "the full map grew");
}

#[cfg(feature = "drills")]
#[tokio::test]
async fn ts_TestInvAuthDrillFloodAtDefaultCapacity() {
    let w = world();
    let ts = &w.ts;
    let now = ts.state.clock.unix();
    ts.set_peer(ip("192.0.2.9"));
    assert_eq!(ts.post("/api/v1/auth/nostr/challenge", Cred::None, &json!({})).await.code(), 200);
    for i in 0..40_000u32 {
        ts.state.limiter.rate.allow(&format!("flood:{i}"), now);
    }
    assert!(ts.state.limiter.rate.len() <= 32_768, "the rate map grew past its cap");
    // Known clients keep working; a new one is refused, not let through.
    assert_eq!(ts.post("/api/v1/auth/nostr/challenge", Cred::None, &json!({})).await.code(), 200, "a flood evicted a live client");
    ts.set_peer(ip("192.0.2.10"));
    assert_eq!(ts.post("/api/v1/auth/nostr/challenge", Cred::None, &json!({})).await.code(), 429, "a full map let a new client through");
    // A minute later there is room again.
    ts.advance(61);
    assert_eq!(ts.post("/api/v1/auth/nostr/challenge", Cred::None, &json!({})).await.code(), 200);
}

#[cfg(feature = "drills")]
#[tokio::test]
async fn ts_TestInvAuthDrillStepUpOracleAtDefaults() {
    let w = world();
    let ts = &w.ts;
    ts.set_peer(ip("203.0.113.66"));
    let mut codes = vec![];
    for _ in 0..25 {
        let r = ts.patch("/api/v1/me/profile", b(&w.owner), &json!({"email_reset_allowed": false, "current_password": WRONG})).await;
        codes.push((r.code(), r.body.clone()));
    }
    assert_eq!(codes.iter().filter(|c| c.0 == 403).count(), 20, "{:?}", codes.iter().map(|c| c.0).collect::<Vec<_>>());
    assert!(codes.iter().filter(|c| c.0 == 403).all(|c| c.1 == codes[0].1), "wrong step-ups answer differently");
    // Once limited, right and wrong passwords answer alike.
    let right = ts.patch("/api/v1/me/profile", b(&w.owner), &json!({"email_reset_allowed": false, "current_password": PASSWORD})).await;
    let wrong = ts.patch("/api/v1/me/profile", b(&w.owner), &json!({"email_reset_allowed": false, "current_password": WRONG})).await;
    assert_eq!((right.code(), &right.body), (wrong.code(), &wrong.body));
    assert_eq!(right.code(), 429);
    assert_eq!(ts.count("SELECT count(*) FROM users WHERE email_reset_allowed = 0"), 0);
}
