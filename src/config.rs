//! Server configuration (B §3): flags first, then `<APP>_*` environment variables.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use ipnet::IpNet;

#[derive(Debug, Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    /// Read from the environment at startup, never logged.
    pub password: Option<String>,
    pub from: String,
    /// `starttls` (default), `tls` or `none` (only for hosts in the outbound allowlist).
    pub security: String,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// The app's short name: cookie, header, env and file prefixes (`notes` in the example app).
    pub app: String,
    pub data: Option<PathBuf>,
    pub listen: SocketAddr,
    /// The address people reach the server at, used to build links; NIP-98 `u` tags and cookie
    /// writes' `Origin` may name it or any of `also_urls`.
    pub public_url: String,
    /// Other addresses the same server answers at, e.g. a box's LAN, tunnel and Tor
    /// addresses. Set by whoever runs the server, never by a request.
    pub also_urls: Vec<String>,
    pub trusted_proxies: Vec<IpNet>,
    pub smtp: Option<SmtpConfig>,
    /// Hosts or CIDRs admin integrations may reach on local addresses.
    pub outbound_allow: Vec<String>,
    /// A Nostr relay beside this server, such as a box's own. The only relay at a local address that
    /// notices may go to. Set by whoever runs the server, never by a request.
    pub nostr_relay: Option<String>,
    /// Where people's own Nostr apps find that relay.
    pub nostr_relay_addresses: Vec<String>,
    /// Other apps in the suite, by name.
    pub peers: BTreeMap<String, String>,
    /// IANA zone for daily jobs. Empty means UTC.
    pub timezone: String,
    /// Backups kept.
    pub backups_kept: usize,
    /// Static web app served at `/` when set.
    pub web_root: Option<PathBuf>,
}

impl Config {
    pub fn for_app(app: &str) -> Self {
        Config {
            app: app.to_string(),
            data: None,
            listen: "127.0.0.1:8080".parse().expect("static addr"),
            public_url: "http://127.0.0.1:8080".into(),
            also_urls: vec![],
            trusted_proxies: vec![],
            smtp: None,
            outbound_allow: vec![],
            nostr_relay: None,
            nostr_relay_addresses: vec![],
            peers: BTreeMap::new(),
            timezone: String::new(),
            backups_kept: 14,
            web_root: None,
        }
    }

    pub fn env_prefix(&self) -> String {
        self.app.to_ascii_uppercase().replace('-', "_")
    }

    /// Fill unset values from `<APP>_*` environment variables.
    pub fn apply_env(&mut self) -> Result<(), String> {
        let p = self.env_prefix();
        let get = |k: &str| std::env::var(format!("{p}_{k}")).ok().filter(|v| !v.is_empty());
        if self.data.is_none() {
            self.data = get("DATA").map(PathBuf::from);
        }
        if let Some(v) = get("LISTEN") {
            self.listen = v.parse().map_err(|_| format!("{p}_LISTEN is not an address"))?;
        }
        if let Some(v) = get("PUBLIC_URL") {
            self.public_url = v;
        }
        if let Some(v) = get("ALSO_URLS") {
            self.also_urls = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        if let Some(v) = get("TRUSTED_PROXIES") {
            self.trusted_proxies = parse_nets(&v).map_err(|e| format!("{p}_TRUSTED_PROXIES: {e}"))?;
        }
        if let Some(v) = get("OUTBOUND_ALLOW") {
            self.outbound_allow = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        if let Some(v) = get("NOSTR_RELAY") {
            match url::Url::parse(&v) {
                Ok(x) if x.scheme() == "ws" || x.scheme() == "wss" => self.nostr_relay = Some(v),
                _ => return Err(format!("{p}_NOSTR_RELAY is not a ws(s) URL")),
            }
        }
        if let Some(v) = get("NOSTR_RELAY_ADDRESSES") {
            self.nostr_relay_addresses = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        if let Some(v) = get("TIMEZONE") {
            self.timezone = v;
        }
        if let Some(v) = get("BACKUPS_KEPT") {
            self.backups_kept = v.parse().map_err(|_| format!("{p}_BACKUPS_KEPT is not a number"))?;
        }
        if let Some(v) = get("WEB_ROOT") {
            self.web_root = Some(PathBuf::from(v));
        }
        if let Some(host) = get("SMTP_HOST") {
            self.smtp = Some(SmtpConfig {
                host,
                port: get("SMTP_PORT").and_then(|v| v.parse().ok()).unwrap_or(587),
                username: get("SMTP_USERNAME"),
                password: get("SMTP_PASSWORD"),
                from: get("SMTP_FROM").unwrap_or_else(|| format!("{}@localhost", self.app)),
                security: get("SMTP_SECURITY").unwrap_or_else(|| "starttls".into()),
            });
        }
        for (k, v) in std::env::vars() {
            if let Some(rest) = k.strip_prefix(&format!("{p}_PEER_")) {
                if let Some(name) = rest.strip_suffix("_URL") {
                    if !v.is_empty() {
                        self.peers.insert(name.to_ascii_lowercase(), v);
                    }
                }
            }
        }
        self.public_url = self.public_url.trim_end_matches('/').to_string();
        for u in &mut self.also_urls {
            *u = u.trim_end_matches('/').to_string();
            match url::Url::parse(u) {
                Ok(x) if x.scheme() == "http" || x.scheme() == "https" => {}
                _ => return Err(format!("{p}_ALSO_URLS: {u} is not an http(s) URL")),
            }
        }
        let primary = self.public_url.clone();
        self.also_urls.retain(|u| *u != primary);
        self.also_urls.dedup();
        Ok(())
    }

    /// Every URL the server answers at: the public URL first, then `also_urls`.
    pub fn urls(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.public_url.as_str()).chain(self.also_urls.iter().map(String::as_str))
    }

    /// `path` (with its query) at each of the server's URLs, the public one first.
    pub fn urls_for(&self, path: &str) -> Vec<String> {
        self.urls().map(|b| format!("{b}{path}")).collect()
    }

    /// Whether `origin` (an `Origin` header) is one of the server's own.
    pub fn is_own_origin(&self, origin: &str) -> bool {
        let o = origin.trim_end_matches('/');
        self.urls().any(|u| crate::routes::origin_of(u) == o)
    }

    pub fn secure_cookies(&self) -> bool {
        self.public_url.starts_with("https://")
    }

    pub fn session_cookie(&self) -> String {
        format!("{}_session", self.app)
    }

    pub fn device_cookie(&self) -> String {
        format!("{}_device", self.app)
    }

    /// `X-<App>-Step-Up`.
    pub fn step_up_header(&self) -> String {
        let mut c = self.app.chars();
        let cap = match c.next() {
            Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
            None => String::new(),
        };
        format!("X-{cap}-Step-Up")
    }

    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        let ip = unmap(ip);
        self.trusted_proxies.iter().any(|n| n.contains(&ip))
    }
}

pub fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

pub fn parse_nets(s: &str) -> Result<Vec<IpNet>, String> {
    s.split(',')
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(|p| {
            p.parse::<IpNet>()
                .or_else(|_| p.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| format!("{p} is not an address or CIDR"))
        })
        .collect()
}
