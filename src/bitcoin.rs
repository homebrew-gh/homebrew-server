//! The bitcoin price, for the apps that show one: an hourly job that asks the admin's own Mempool,
//! then public services, and keeps the last answer. An app switches it on with its own list of
//! sources; one that doesn't makes no request. The requests say nothing about anyone.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{Connection, Transaction};
use serde_json::{json, Value};
use url::Url;

use crate::db::{meta_get, meta_set};
use crate::jobs::{commit, enqueue, exists, handler, JobCtx, JobError, JobHandler};
use crate::outbound::{ip_allowed, Outbound};
use crate::server::{SchedulerProducer, State};

/// The job's kind.
pub const JOB: &str = "btc_price";
/// Where the last price is kept in `server_meta`.
const META: &str = "btc_price_json";
/// A price is a few hundred bytes.
const MAX_PRICE_BODY: usize = 64 * 1024;

/// One place to ask.
#[derive(Clone, Debug)]
pub struct Source {
    pub url: Url,
    /// The admin's own service: plain http is fine, and it may be local when the outbound allowlist
    /// names it. Any other must be https and public.
    pub own: bool,
    /// What the app calls it.
    pub name: &'static str,
}

/// The body of a 200 answer, or nothing; the log has why.
pub type Answer = Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>>;
/// How a source is asked (with the most bytes to read). Tests put a pretend network here.
pub type Fetch = Arc<dyn Fn(&State, &Source, usize) -> Answer + Send + Sync>;

#[derive(Clone)]
pub struct Prices {
    /// `off`: never ask anyone.
    pub off: bool,
    own_mempool: Option<String>,
    others: Vec<Source>,
    fetch: Fetch,
}

impl Prices {
    /// The own Mempool at `own_mempool` when given, then mempool.space.
    pub fn new(own_mempool: Option<&str>, off: bool) -> Self {
        Prices { off, own_mempool: own_mempool.map(str::to_string), others: vec![], fetch: Arc::new(ask) }
    }

    /// As `<APP>_MEMPOOL_URL` and `<APP>_BTC_PRICE` (`off`) say.
    pub fn from_env(prefix: &str) -> Self {
        let get = |k: &str| std::env::var(format!("{prefix}_{k}")).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        Self::new(get("MEMPOOL_URL").as_deref(), get("BTC_PRICE").as_deref() == Some("off"))
    }

    /// Ask Coinbase when neither Mempool answers.
    pub fn or_coinbase(mut self) -> Self {
        self.others.extend(Url::parse("https://api.coinbase.com/v2/prices/BTC-USD/spot").ok().map(|url| Source { url, own: false, name: "Coinbase" }));
        self
    }

    pub fn with_fetch(mut self, fetch: Fetch) -> Self {
        self.fetch = fetch;
        self
    }

    /// The same route on the own Mempool, then on mempool.space.
    pub fn mempools(&self, path: &str) -> Vec<Source> {
        [(self.own_mempool.as_deref(), true, "your mempool"), (Some("https://mempool.space"), false, "mempool.space")]
            .into_iter()
            .filter_map(|(base, own, name)| {
                let url = Url::parse(&format!("{}{path}", base?.trim_end_matches('/'))).ok()?;
                matches!(url.scheme(), "http" | "https").then_some(Source { url, own, name })
            })
            .collect()
    }

    /// Ask one source. Nothing when prices are off.
    pub async fn ask(&self, st: &State, source: &Source, max_body: usize) -> Option<Vec<u8>> {
        if self.off {
            return None;
        }
        (self.fetch)(st, source, max_body).await
    }
}

/// Through the crate's outbound clients, which check every address and redirect.
fn ask(st: &State, source: &Source, max_body: usize) -> Answer {
    let (out, source) = (st.outbound.clone(), source.clone());
    Box::pin(async move {
        if source.own {
            return out.get_bytes(false, source.url.as_str(), max_body).await.ok();
        }
        // An address written as an IP needs no DNS, where the client checks it.
        let ip = match source.url.host()? {
            url::Host::Ipv4(ip) => Some(ip.into()),
            url::Host::Ipv6(ip) => Some(ip.into()),
            url::Host::Domain(_) => None,
        };
        if source.url.scheme() != "https" || ip.is_some_and(|ip| !ip_allowed(ip)) {
            tracing::warn!(target: "outbound", "refused an address that isn't https or isn't public");
            return None;
        }
        let r = out.client(true).get(source.url).timeout(Duration::from_secs(20)).send().await;
        let r = r.map_err(|e| tracing::warn!(target: "outbound", "request failed: {}", e.without_url())).ok()?;
        if !r.status().is_success() || r.url().scheme() != "https" {
            tracing::warn!(target: "outbound", "remote answered {}", r.status());
            return None;
        }
        Outbound::body_capped(r, max_body).await.ok()
    })
}

/// A positive dollar amount as a plain decimal, unrounded.
pub fn dollars(v: &Value) -> Option<String> {
    let t = match v {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.trim().to_string(),
        _ => return None,
    };
    let ok = crate::records::valid_decimal(&t, 30) && !t.starts_with('-') && t.bytes().any(|b| (b'1'..=b'9').contains(&b));
    ok.then_some(t)
}

/// `{"USD": 86602}` (Mempool) or `{"data": {"amount": "86493.515"}}` (Coinbase).
fn read(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    dollars(v.get("USD").unwrap_or(&v["data"]["amount"]))
}

/// The last price, `{usd, as_of_utc, source}`, however old.
pub fn current(conn: &Connection) -> rusqlite::Result<Option<Value>> {
    Ok(meta_get(conn, META)?.and_then(|t| serde_json::from_str(&t).ok()))
}

/// What an app does with a new price, in the transaction that keeps it.
pub type OnPrice = Arc<dyn Fn(&Transaction<'_>, &State, &str) -> rusqlite::Result<()> + Send + Sync>;

/// The handler for [`JOB`]. When nobody answers, the last price and its time stay.
pub fn job(prices: Prices, on_price: Option<OnPrice>) -> JobHandler {
    handler(move |ctx: JobCtx| {
        let (prices, on_price) = (prices.clone(), on_price.clone());
        async move {
            let mut found = None;
            for s in prices.mempools("/api/v1/prices").iter().chain(&prices.others) {
                found = prices.ask(&ctx.state, s, MAX_PRICE_BODY).await.and_then(|b| read(&b)).map(|usd| (usd, s.name));
                if found.is_some() {
                    break;
                }
                tracing::warn!("no bitcoin price from {}", s.name);
            }
            let Some((usd, source)) = found else { return Err(JobError::Transient("no bitcoin price from anyone".into())) };
            let st = ctx.state.clone();
            let price = json!({"usd": usd, "as_of_utc": st.now(), "source": source}).to_string();
            commit(&ctx, move |tx| {
                let keep = || {
                    meta_set(tx, META, &price)?;
                    on_price.as_ref().map_or(Ok(()), |f| f(tx, &st, &usd))
                };
                keep().map_err(|e| JobError::Transient(e.to_string()))
            })
            .await
        }
    })
}

/// Whether the app has a use for a price right now.
pub type Wanted = Arc<dyn Fn(&Transaction<'_>) -> rusqlite::Result<bool> + Send + Sync>;

/// Queues [`JOB`] once a UTC hour, while the app wants it.
pub fn producer(prices: &Prices, wanted: Wanted) -> SchedulerProducer {
    let off = prices.off;
    Arc::new(move |_: &State, tx: &Transaction<'_>, now| {
        if off || !wanted(tx)? {
            return Ok(());
        }
        let now = crate::clock::fmt_utc(now);
        let key = format!("{JOB}:{}", &now[..13]);
        if !exists(tx, &key)? {
            enqueue(tx, &now, JOB, Some(&key), &json!({}), None)?;
        }
        Ok(())
    })
}

#[cfg(all(test, feature = "testkit"))]
mod tests {
    use super::*;
    use crate::testkit::TestServer;
    use crate::App;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<(HashMap<&'static str, String>, Vec<String>)>>);
    impl Fake {
        fn says(&self, host: &'static str, body: &str) {
            self.0.lock().unwrap().0.insert(host, body.into());
        }
        fn asked(&self) -> Vec<String> {
            std::mem::take(&mut self.0.lock().unwrap().1)
        }
        fn fetch(&self) -> Fetch {
            let f = self.clone();
            Arc::new(move |_: &State, s: &Source, _| {
                let mut g = f.0.lock().unwrap();
                g.1.push(s.url.to_string());
                let a = g.0.get(s.url.host_str().unwrap()).cloned().map(String::into_bytes);
                Box::pin(async move { a })
            })
        }
    }

    fn server(prices: Prices, wanted: bool, on_price: Option<OnPrice>) -> TestServer {
        let mut a = App::new("notes", "0", &[]);
        a.jobs = vec![(JOB, job(prices.clone(), on_price))];
        a.scheduler = vec![producer(&prices, Arc::new(move |_| Ok(wanted)))];
        TestServer::new(a)
    }
    async fn hour(ts: &TestServer) -> Option<Value> {
        crate::jobs::scheduler_once(&ts.state).await.unwrap();
        ts.run_jobs().await;
        let p = ts.sql(current).unwrap();
        ts.advance(3600);
        p
    }

    #[tokio::test]
    async fn price_asks_in_order_and_keeps_the_last() {
        let f = Fake::default();
        let ts = server(Prices::new(Some("http://own.local:8080/"), false).or_coinbase().with_fetch(f.fetch()), true, None);
        assert_eq!(hour(&ts).await, None);
        assert_eq!(f.asked(), ["http://own.local:8080/api/v1/prices", "https://mempool.space/api/v1/prices", "https://api.coinbase.com/v2/prices/BTC-USD/spot"]);
        // The failed job would try again; what follows is about the order.
        f.says("api.coinbase.com", r#"{"data":{"amount":"86493.515"}}"#);
        let p = hour(&ts).await.unwrap();
        assert_eq!((&p["usd"], &p["source"]), (&json!("86493.515"), &json!("Coinbase")));
        f.says("mempool.space", r#"{"USD":90000,"EUR":1}"#);
        assert_eq!(hour(&ts).await.unwrap()["source"], "mempool.space");
        f.says("own.local", r#"{"USD":100000.5}"#);
        f.asked();
        let own = hour(&ts).await.unwrap();
        assert_eq!((&own["usd"], &own["source"]), (&json!("100000.5"), &json!("your mempool")));
        assert_eq!(f.asked().len(), 1, "the first answer is enough");
        // Nonsense isn't a price, and the last one stays with its time.
        for bad in ["", "{}", r#"{"USD":0}"#, r#"{"USD":-1}"#, r#"{"USD":"x"}"#, r#"{"USD":null}"#, r#"{"USD":1e99}"#] {
            for host in ["own.local", "mempool.space", "api.coinbase.com"] {
                f.says(host, bad);
            }
            assert_eq!(hour(&ts).await.unwrap(), own, "{bad}");
        }
    }

    #[tokio::test]
    async fn price_off_or_unwanted_asks_nobody() {
        for (off, wanted) in [(true, true), (false, false)] {
            let f = Fake::default();
            f.says("mempool.space", r#"{"USD":1}"#);
            let ts = server(Prices::new(None, off).with_fetch(f.fetch()), wanted, None);
            assert_eq!(hour(&ts).await, None);
            assert_eq!((f.asked().len(), ts.count("SELECT count(*) FROM jobs WHERE kind = 'btc_price'")), (0, 0));
            if off {
                ts.enqueue(JOB, json!({}));
                ts.run_jobs().await;
                assert!(f.asked().is_empty(), "a job left from before it was turned off");
            }
        }
    }

    /// The app's own step and the price are kept together or not at all.
    #[tokio::test]
    async fn price_step_is_all_or_nothing() {
        let f = Fake::default();
        f.says("mempool.space", r#"{"USD":5}"#);
        let fail = Arc::new(Mutex::new(true));
        let (fail2, prices) = (fail.clone(), Prices::new(None, false).with_fetch(f.fetch()));
        let step: OnPrice = Arc::new(move |tx, _, usd| {
            meta_set(tx, "step", usd)?;
            if *fail2.lock().unwrap() { Err(rusqlite::Error::InvalidQuery) } else { Ok(()) }
        });
        let ts = server(prices, true, Some(step));
        let kept = |ts: &TestServer| ts.sql(|c| meta_get(c, "step")).unwrap();
        assert_eq!((hour(&ts).await, kept(&ts)), (None, None));
        *fail.lock().unwrap() = false;
        assert!(hour(&ts).await.is_some());
        assert_eq!(kept(&ts).as_deref(), Some("5"));
    }

    /// The real client: a public source must be https and public; the own one needs the allowlist.
    #[tokio::test]
    async fn price_real_requests_are_checked() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", l.local_addr().unwrap());
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hit = hits.clone();
        let answer = move || {
            hit.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { r#"{"USD":7}"# }
        };
        tokio::spawn(async move { axum::serve(l, axum::Router::new().fallback(answer)).await });
        let prices = Prices::new(Some(&at), false);
        let ts = server(prices.clone(), false, None);
        let own = prices.mempools("/api/v1/prices").remove(0);
        assert_eq!(prices.ask(&ts.state, &own, 100).await, None, "a local address nobody allowed");
        ts.state.outbound.allow_host_for_test("127.0.0.1");
        assert!(prices.ask(&ts.state, &own, 100).await.is_some());
        assert_eq!(prices.ask(&ts.state, &own, 3).await, None, "longer than asked for");
        let before = hits.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(before, 2);
        for url in [at.as_str(), "https://127.0.0.1/", "https://[::1]/", "http://example.com/"] {
            let public = Source { url: Url::parse(url).unwrap(), own: false, name: "x" };
            assert_eq!(prices.ask(&ts.state, &public, 100).await, None, "{url}");
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), before, "refused before anything was sent");
    }
}
