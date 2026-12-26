//! Every request the server makes (B §12; TS §10.4): `http`/`https` only, no environment proxy,
//! the IP checked after DNS, at most 5 checked redirects, timeouts and body caps, fixed error text.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use futures_util::StreamExt;
use ipnet::IpNet;
use serde_json::Value;

/// TS §10.4's list: an address is allowed only if global unicast and in none of these.
pub fn ip_allowed(ip: IpAddr) -> bool {
    let ip = crate::config::unmap(ip);
    const BLOCKED: &[&str] = &[
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
        "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128",
        "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10", "ff00::/8",
    ];
    if BLOCKED.iter().any(|n| n.parse::<IpNet>().map(|n| n.contains(&ip)).unwrap_or(false)) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !(v4.is_broadcast() || v4 == Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(v6) => {
            // Global unicast is 2000::/3.
            (v6.segments()[0] & 0xe000) == 0x2000 && v6 != Ipv6Addr::UNSPECIFIED
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Allow {
    pub hosts: Vec<String>,
    pub nets: Vec<IpNet>,
}

impl Allow {
    pub fn parse(entries: &[String]) -> Self {
        let mut a = Allow::default();
        for e in entries {
            let e = e.trim().to_ascii_lowercase();
            if let Ok(n) = e.parse::<IpNet>() {
                a.nets.push(n);
            } else if let Ok(ip) = e.parse::<IpAddr>() {
                a.nets.push(IpNet::from(ip));
            } else if !e.is_empty() {
                a.hosts.push(e);
            }
        }
        a
    }
}

/// Which addresses a client may reach.
#[derive(Clone)]
struct Policy {
    /// `None`: URLs people type; never local. `Some`: admin integrations; local only as listed.
    admin: Option<Arc<RwLock<Allow>>>,
}

impl Policy {
    fn ip_ok(&self, host: &str, ip: IpAddr) -> bool {
        if ip_allowed(ip) {
            return true;
        }
        match &self.admin {
            None => false,
            Some(a) => {
                let a = a.read().unwrap();
                let ip = crate::config::unmap(ip);
                a.nets.iter().any(|n| n.contains(&ip)) || a.hosts.iter().any(|h| h == &host.to_ascii_lowercase())
            }
        }
    }
}

struct Resolver {
    policy: Policy,
}

impl reqwest::dns::Resolve for Resolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let policy = self.policy.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let ok: Vec<SocketAddr> = addrs.into_iter().filter(|a| policy.ip_ok(&host, a.ip())).collect();
            if ok.is_empty() {
                return Err(Box::new(std::io::Error::other("address not allowed")) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(ok.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn url_ok(policy: &Policy, url: &url::Url) -> bool {
    if url.scheme() != "http" && url.scheme() != "https" {
        return false;
    }
    match url.host() {
        Some(url::Host::Ipv4(ip)) => policy.ip_ok(&ip.to_string(), IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => policy.ip_ok(&ip.to_string(), IpAddr::V6(ip)),
        Some(url::Host::Domain(_)) => true,
        None => false,
    }
}

fn build(policy: Policy, timeout: Duration) -> reqwest::Client {
    builder(policy).read_timeout(Duration::from_secs(15)).timeout(timeout).build().expect("http client")
}

/// What every client has: no proxy, checked addresses and redirects.
fn builder(policy: Policy) -> reqwest::ClientBuilder {
    let p2 = policy.clone();
    reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(Resolver { policy: policy.clone() }))
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            // `previous` holds every URL requested so far, the first included: this is redirect number
            // `previous().len()`.
            if attempt.previous().len() > 5 || !url_ok(&p2, attempt.url()) {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .connect_timeout(Duration::from_secs(10))
        .user_agent("homebrew-server")
}

#[derive(Clone)]
pub struct Outbound {
    user: reqwest::Client,
    admin: reqwest::Client,
    /// Admin integrations whose answer is read as it arrives. Its limits are each call's own.
    stream: reqwest::Client,
    user_policy: Policy,
    admin_policy: Policy,
    allow: Arc<RwLock<Allow>>,
}

/// How long an answer read in pieces may take, and how large it may be.
#[derive(Debug, Clone, Copy)]
pub struct StreamLimits {
    /// Until the answer begins, and between two pieces.
    pub silence: Duration,
    /// From asking to the last piece.
    pub total: Duration,
    pub bytes: usize,
}

/// An answer that is still arriving. Dropping it hangs up.
pub struct AdminStream {
    resp: reqwest::Response,
    silence: Duration,
    ends: tokio::time::Instant,
    left: usize,
}

impl AdminStream {
    /// The next piece; `None` when the answer is complete.
    pub async fn next(&mut self) -> Result<Option<bytes::Bytes>, &'static str> {
        let by = self.ends.min(tokio::time::Instant::now() + self.silence);
        match tokio::time::timeout_at(by, self.resp.chunk()).await {
            Ok(Ok(Some(piece))) => {
                self.left = self.left.checked_sub(piece.len()).ok_or(DELIVERY_FAILED)?;
                Ok(Some(piece))
            }
            Ok(Ok(None)) => Ok(None),
            _ => Err(DELIVERY_FAILED),
        }
    }
}

/// The only error text a person sees.
pub const DELIVERY_FAILED: &str = "delivery failed";

impl Outbound {
    pub fn new(allow: Allow) -> Self {
        let allow = Arc::new(RwLock::new(allow));
        let user_policy = Policy { admin: None };
        let admin_policy = Policy { admin: Some(allow.clone()) };
        Outbound {
            user: build(user_policy.clone(), Duration::from_secs(20)),
            admin: build(admin_policy.clone(), Duration::from_secs(20)),
            stream: builder(admin_policy.clone()).build().expect("http client"),
            user_policy,
            admin_policy,
            allow,
        }
    }

    /// Test seam (TS §10.8 `AllowOutboundHostForTest`).
    pub fn allow_host_for_test(&self, host_or_cidr: &str) {
        let extra = Allow::parse(&[host_or_cidr.to_string()]);
        let mut a = self.allow.write().unwrap();
        a.hosts.extend(extra.hosts);
        a.nets.extend(extra.nets);
    }

    pub fn client(&self, user_supplied: bool) -> &reqwest::Client {
        if user_supplied {
            &self.user
        } else {
            &self.admin
        }
    }

    fn check(&self, user_supplied: bool, url: &str) -> Result<url::Url, ()> {
        let u = url::Url::parse(url).map_err(|_| ())?;
        let p = if user_supplied { &self.user_policy } else { &self.admin_policy };
        if url_ok(p, &u) {
            Ok(u)
        } else {
            Err(())
        }
    }

    /// Read a response body up to `cap` bytes; longer fails.
    pub async fn body_capped(resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, ()> {
        let mut out = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| ())?;
            if out.len() + chunk.len() > cap {
                return Err(());
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// POST JSON to a URL a person entered (webhooks). Errors are logged, never shown.
    pub async fn post_json_user(&self, url: &str, body: &Value, headers: &[(&str, String)]) -> Result<(), &'static str> {
        self.post(true, url, body, headers, None).await.map(|_| ())
    }

    /// POST JSON to an admin-configured service; returns the JSON answer (capped at 2 MiB).
    pub async fn post_json_admin(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<Value, &'static str> {
        let bytes = self.post(false, url, body, &[], bearer).await?;
        serde_json::from_slice(&bytes).map_err(|_| DELIVERY_FAILED)
    }

    /// POST JSON to an admin-configured service and read its answer as it arrives, for answers that
    /// take longer than `post_json_admin` waits. `Err` holds the status when there was one.
    pub async fn post_json_admin_stream(&self, url: &str, body: &Value, bearer: Option<&str>, limits: StreamLimits) -> Result<AdminStream, Option<u16>> {
        let u = self.check(false, url).map_err(|_| None)?;
        let ends = tokio::time::Instant::now() + limits.total;
        let mut req = self.stream.post(u).json(body);
        if let Some(b) = bearer {
            req = req.bearer_auth(b);
        }
        let resp = tokio::time::timeout(limits.silence.min(limits.total), req.send())
            .await
            .map_err(|_| {
                tracing::warn!(target: "outbound", "no answer in time");
                None
            })?
            .map_err(|e| {
                tracing::warn!(target: "outbound", "request failed: {}", e.without_url());
                None
            })?;
        if !resp.status().is_success() {
            tracing::warn!(target: "outbound", "remote answered {}", resp.status());
            return Err(Some(resp.status().as_u16()));
        }
        Ok(AdminStream { resp, silence: limits.silence, ends, left: limits.bytes })
    }

    async fn post(&self, user: bool, url: &str, body: &Value, headers: &[(&str, String)], bearer: Option<&str>) -> Result<Vec<u8>, &'static str> {
        let u = self.check(user, url).map_err(|_| DELIVERY_FAILED)?;
        if bearer.is_some() && u.scheme() != "https" && user {
            return Err(DELIVERY_FAILED);
        }
        let mut req = self.client(user).post(u).json(body);
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        if let Some(b) = bearer {
            req = req.bearer_auth(b);
        }
        let resp = req.send().await.map_err(|e| {
            tracing::warn!(target: "outbound", "request failed: {e}");
            DELIVERY_FAILED
        })?;
        if !resp.status().is_success() {
            tracing::warn!(target: "outbound", "remote answered {}", resp.status());
            return Err(DELIVERY_FAILED);
        }
        Self::body_capped(resp, if user { 64 * 1024 } else { 2 * 1024 * 1024 }).await.map_err(|_| DELIVERY_FAILED)
    }

    /// GET JSON from another app of the suite with a person's key for it (capped at 2 MiB). `Err`
    /// holds the status when there was one.
    pub async fn get_json_admin(&self, url: &str, bearer: &str) -> Result<Value, Option<u16>> {
        self.get_json_admin_open(url, Some(bearer)).await
    }

    /// The same from an admin-configured service that may need no key.
    pub async fn get_json_admin_open(&self, url: &str, bearer: Option<&str>) -> Result<Value, Option<u16>> {
        let u = self.check(false, url).map_err(|_| None)?;
        let mut req = self.client(false).get(u);
        if let Some(b) = bearer {
            req = req.bearer_auth(b);
        }
        let resp = req.send().await.map_err(|e| {
            tracing::warn!(target: "outbound", "request failed: {}", e.without_url());
            None
        })?;
        if !resp.status().is_success() {
            tracing::warn!(target: "outbound", "remote answered {}", resp.status());
            return Err(Some(resp.status().as_u16()));
        }
        let bytes = Self::body_capped(resp, 2 * 1024 * 1024).await.map_err(|_| None)?;
        serde_json::from_slice(&bytes).map_err(|_| None)
    }

    /// GET a URL (feeds and the like) with a body cap.
    pub async fn get_bytes(&self, user: bool, url: &str, cap: usize) -> Result<Vec<u8>, &'static str> {
        let u = self.check(user, url).map_err(|_| DELIVERY_FAILED)?;
        let resp = self.client(user).get(u).send().await.map_err(|e| {
            tracing::warn!(target: "outbound", "request failed: {e}");
            DELIVERY_FAILED
        })?;
        if !resp.status().is_success() {
            return Err(DELIVERY_FAILED);
        }
        Self::body_capped(resp, cap).await.map_err(|_| DELIVERY_FAILED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TS `TestInvP2OutIPAllowedTable`.
    #[test]
    #[allow(non_snake_case)]
    fn ts_TestInvP2OutIPAllowedTable() {
        for blocked in [
            "127.0.0.1", "127.255.255.254", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1",
            "192.0.0.8", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.255.255.250", "240.0.0.1",
            "255.255.255.255", "0.0.0.0", "0.1.2.3", "::", "::1", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "::ffff:127.0.0.1",
            "::ffff:10.0.0.1", "64:ff9b::7f00:1", "64:ff9b:1::1", "2001:db8::1", "2001::1", "2002:7f00:1::1", "100::1", "3fff::1",
        ] {
            assert!(!ip_allowed(blocked.parse().unwrap()), "{blocked} should be blocked");
        }
        for ok in ["1.1.1.1", "8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:1.1.1.1"] {
            assert!(ip_allowed(ok.parse().unwrap()), "{ok} should be allowed");
        }
    }

    /// A service that answers as `f` writes: the request it got, then the answer in pieces.
    async fn service<F, Fut>(f: F) -> (String, Outbound)
    where
        F: Fn(String, tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        use tokio::io::AsyncReadExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", l.local_addr().unwrap());
        let f = Arc::new(f);
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                let f = f.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0; 4096];
                    let n = c.read(&mut buf).await.unwrap();
                    f(String::from_utf8_lossy(&buf[..n]).to_string(), c).await;
                });
            }
        });
        let out = Outbound::new(Allow::default());
        out.allow_host_for_test("127.0.0.1");
        (at, out)
    }
    const HEAD: &str = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
    fn limits() -> StreamLimits {
        StreamLimits { silence: Duration::from_millis(400), total: Duration::from_secs(5), bytes: 1000 }
    }

    #[tokio::test]
    async fn a_streamed_answer_comes_in_pieces_as_they_are_sent() {
        use tokio::io::AsyncWriteExt;
        let (go, wait) = tokio::sync::mpsc::unbounded_channel::<()>();
        let wait = Arc::new(tokio::sync::Mutex::new(wait));
        let (at, out) = service(move |req, mut c| {
            let wait = wait.clone();
            async move {
                assert!(req.starts_with("POST /v1/x ") && req.to_lowercase().contains("authorization: bearer k1") && req.ends_with("{\"a\":1}"), "{req}");
                c.write_all(format!("{HEAD}one").as_bytes()).await.unwrap();
                // The second piece is sent only once the first was read.
                wait.lock().await.recv().await;
                c.write_all(b"two").await.unwrap();
            }
        })
        .await;
        let mut a = out.post_json_admin_stream(&format!("{at}/v1/x"), &serde_json::json!({"a": 1}), Some("k1"), limits()).await.unwrap();
        assert_eq!(a.next().await.unwrap().as_deref(), Some(&b"one"[..]));
        go.send(()).unwrap();
        assert_eq!(a.next().await.unwrap().as_deref(), Some(&b"two"[..]));
        assert_eq!(a.next().await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_stream_stops_at_silence_at_its_size_and_at_its_total_time() {
        use tokio::io::AsyncWriteExt;
        let (at, out) = service(|req, mut c| async move {
            c.write_all(HEAD.as_bytes()).await.unwrap();
            if req.contains("/quiet") {
                c.write_all(b"x").await.unwrap();
                tokio::time::sleep(Duration::from_secs(3)).await;
            } else if req.contains("/big") {
                c.write_all(&[b'x'; 1001]).await.unwrap();
            } else {
                while c.write_all(b"x").await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        })
        .await;
        for (path, l) in [("quiet", limits()), ("big", limits()), ("slow", StreamLimits { total: Duration::from_millis(500), ..limits() })] {
            let t = std::time::Instant::now();
            let mut a = out.post_json_admin_stream(&format!("{at}/{path}"), &serde_json::json!({}), None, l).await.unwrap();
            let end = loop {
                match a.next().await {
                    Ok(Some(_)) => {}
                    other => break other,
                }
            };
            assert_eq!(end, Err(DELIVERY_FAILED), "{path}");
            assert!(t.elapsed() < Duration::from_secs(2), "{path}");
        }
    }

    #[tokio::test]
    async fn a_dropped_stream_hangs_up() {
        use tokio::io::AsyncWriteExt;
        let (told, mut hung_up) = tokio::sync::mpsc::unbounded_channel::<()>();
        let (at, out) = service(move |_, mut c| {
            let told = told.clone();
            async move {
                c.write_all(HEAD.as_bytes()).await.unwrap();
                while c.write_all(b"x").await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let _ = told.send(());
            }
        })
        .await;
        let mut a = out.post_json_admin_stream(&at, &serde_json::json!({}), None, limits()).await.unwrap();
        a.next().await.unwrap();
        drop(a);
        tokio::time::timeout(Duration::from_secs(2), hung_up.recv()).await.expect("the service was still sending").unwrap();
    }

    #[tokio::test]
    async fn a_stream_is_only_opened_to_an_allowed_address_and_tells_a_refusal_apart() {
        use tokio::io::AsyncWriteExt;
        let (at, out) = service(|req, mut c| async move {
            let head = if req.contains("/away") { "HTTP/1.1 307 X\r\nlocation: http://127.0.0.2:9/\r\ncontent-length: 0\r\n\r\n" } else { "HTTP/1.1 402 X\r\ncontent-length: 0\r\n\r\n" };
            c.write_all(head.as_bytes()).await.unwrap();
        })
        .await;
        let ask = |o: Outbound, url: String| async move { o.post_json_admin_stream(&url, &serde_json::json!({}), None, limits()).await.map(|_| ()) };
        assert_eq!(ask(out.clone(), format!("{at}/x")).await, Err(Some(402)));
        assert_eq!(ask(out.clone(), format!("{at}/away")).await, Err(Some(307)), "a redirect to an address that isn't allowed is not followed");
        assert_eq!(ask(Outbound::new(Allow::default()), format!("{at}/x")).await, Err(None));
        assert_eq!(ask(out.clone(), "file:///etc/passwd".into()).await, Err(None));
        assert_eq!(out.get_json_admin_open(&format!("{at}/x"), None).await, Err(Some(402)));
    }
}
