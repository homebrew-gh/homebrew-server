//! The one password limiter and the bounded request-rate map (TS §8, Security mechanisms, 1).
//!
//! Every password check reserves an attempt here **before** argon2 runs; success refunds it.
//! Failure buckets are never evicted before they expire. The request-rate map is bounded and,
//! when full, refuses new keys instead of evicting anything.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy)]
pub struct PasswordLimits {
    pub per_address: u32,
    pub per_address_window: i64,
    pub per_account: u32,
    pub per_account_window: i64,
    pub per_device: u32,
    pub per_device_window: i64,
}

impl Default for PasswordLimits {
    fn default() -> Self {
        PasswordLimits {
            per_address: 20,
            per_address_window: 15 * 60,
            per_account: 50,
            per_account_window: 3600,
            per_device: 5,
            per_device_window: 15 * 60,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Bucket {
    count: u32,
    window_start: i64,
}

impl Bucket {
    fn live(&mut self, now: i64, window: i64) -> &mut Self {
        if now - self.window_start >= window {
            self.count = 0;
            self.window_start = now;
        }
        self
    }
}

/// The address key: IPv4 /32, IPv6 /64.
pub fn address_key(ip: IpAddr) -> String {
    match crate::config::unmap(ip) {
        IpAddr::V4(v4) => format!("4:{v4}"),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("6:{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

#[derive(Debug)]
pub enum Reservation {
    /// Counted in the device's own bucket.
    Device { device_id: String },
    /// Counted in the address and account buckets.
    Shared { address: String, account: String },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// `429`.
    Limited,
}

struct Inner {
    limits: PasswordLimits,
    address: HashMap<String, Bucket>,
    account: HashMap<String, Bucket>,
    device: HashMap<String, Bucket>,
    last_sweep: i64,
}

pub struct Limiter {
    inner: Mutex<Inner>,
    pub rate: RateMap,
}

impl Default for Limiter {
    fn default() -> Self {
        Self::new()
    }
}

impl Limiter {
    pub fn new() -> Self {
        Limiter {
            inner: Mutex::new(Inner {
                limits: PasswordLimits::default(),
                address: HashMap::new(),
                account: HashMap::new(),
                device: HashMap::new(),
                last_sweep: 0,
            }),
            rate: RateMap::new(32_768, 60),
        }
    }

    /// Test hook (TS `SetPasswordLimits`).
    pub fn set_password_limits(&self, per_address: u32, per_account: u32, per_device: u32) {
        let mut g = self.inner.lock().unwrap();
        g.limits.per_address = per_address;
        g.limits.per_account = per_account;
        g.limits.per_device = per_device;
    }

    /// Reserve one attempt. `device_id` is set only when the caller presented a valid trusted-device
    /// token for this same account.
    pub fn reserve(
        &self,
        ip: IpAddr,
        account_key: &str,
        device_id: Option<&str>,
        now: i64,
    ) -> Result<Reservation, Refused> {
        let mut g = self.inner.lock().unwrap();
        let l = g.limits;
        if let Some(dev) = device_id {
            let b = g.device.entry(dev.to_string()).or_default().live(now, l.per_device_window);
            if b.count >= l.per_device {
                return Err(Refused::Limited);
            }
            b.count += 1;
            return Ok(Reservation::Device { device_id: dev.to_string() });
        }
        if now - g.last_sweep >= 60 {
            g.last_sweep = now;
            g.address.retain(|_, b| now - b.window_start < l.per_address_window);
            g.account.retain(|_, b| now - b.window_start < l.per_account_window);
            g.device.retain(|_, b| now - b.window_start < l.per_device_window);
        }
        let addr = address_key(ip);
        // A full address is refused before the account map is touched, so one address can't grow
        // the account map with made-up names.
        let a_full = {
            let b = g.address.entry(addr.clone()).or_default().live(now, l.per_address_window);
            b.count >= l.per_address
        };
        if a_full {
            return Err(Refused::Limited);
        }
        let c_full = {
            let b = g.account.entry(account_key.to_string()).or_default().live(now, l.per_account_window);
            b.count >= l.per_account
        };
        if c_full {
            return Err(Refused::Limited);
        }
        g.address.get_mut(&addr).expect("just inserted").count += 1;
        g.account.get_mut(account_key).expect("just inserted").count += 1;
        Ok(Reservation::Shared { address: addr, account: account_key.to_string() })
    }

    /// A successful check gives the attempt back.
    pub fn refund(&self, r: Reservation) {
        let mut g = self.inner.lock().unwrap();
        match r {
            Reservation::Device { device_id } => {
                if let Some(b) = g.device.get_mut(&device_id) {
                    b.count = b.count.saturating_sub(1);
                }
            }
            Reservation::Shared { address, account } => {
                if let Some(b) = g.address.get_mut(&address) {
                    b.count = b.count.saturating_sub(1);
                }
                if let Some(b) = g.account.get_mut(&account) {
                    b.count = b.count.saturating_sub(1);
                }
            }
        }
    }

    /// After a failed attempt in a device's bucket: has it reached its limit (so the token is revoked)?
    pub fn device_exhausted(&self, device_id: &str, now: i64) -> bool {
        let mut g = self.inner.lock().unwrap();
        let l = g.limits;
        let b = g.device.entry(device_id.to_string()).or_default().live(now, l.per_device_window);
        b.count >= l.per_device
    }

    /// Drop expired failure buckets. Never drops a live one.
    pub fn sweep(&self, now: i64) {
        let mut g = self.inner.lock().unwrap();
        let l = g.limits;
        g.address.retain(|_, b| now - b.window_start < l.per_address_window);
        g.account.retain(|_, b| now - b.window_start < l.per_account_window);
        g.device.retain(|_, b| now - b.window_start < l.per_device_window);
    }

    /// Test hook: how many failure buckets are held.
    pub fn failure_buckets(&self) -> usize {
        let g = self.inner.lock().unwrap();
        g.address.len() + g.account.len() + g.device.len()
    }
}

/// A bounded per-key request-rate map: `limit` requests per key per minute. When full, a new key is
/// refused (fail closed) rather than evicting a live one.
pub struct RateMap {
    inner: Mutex<RateInner>,
}

struct RateInner {
    max_keys: usize,
    per_minute: u32,
    map: HashMap<String, Bucket>,
    /// When the full map was last swept: at most once a second, so a flood of new keys costs
    /// O(1) each (TS TestInvAuthDrillLimiterCostDoesNotGrowWithKeys).
    last_sweep: i64,
}

impl RateMap {
    pub fn new(max_keys: usize, per_minute: u32) -> Self {
        RateMap { inner: Mutex::new(RateInner { max_keys, per_minute, map: HashMap::new(), last_sweep: i64::MIN }) }
    }

    /// How many keys are held.
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Test hooks (TS `SetRateLimiterMaxKeys`, `SetRateLimits`).
    pub fn set_max_keys(&self, n: usize) {
        self.inner.lock().unwrap().max_keys = n;
    }
    pub fn set_per_minute(&self, n: u32) {
        self.inner.lock().unwrap().per_minute = n;
    }

    /// `true` when the request may go ahead.
    pub fn allow(&self, key: &str, now: i64) -> bool {
        let mut g = self.inner.lock().unwrap();
        let per = g.per_minute;
        if !g.map.contains_key(key) {
            if g.map.len() >= g.max_keys {
                if g.last_sweep != now {
                    g.last_sweep = now;
                    g.map.retain(|_, b| now - b.window_start < 60);
                }
                if g.map.len() >= g.max_keys {
                    return false;
                }
            }
            g.map.insert(key.to_string(), Bucket { count: 0, window_start: now });
        }
        let b = g.map.get_mut(key).expect("present").live(now, 60);
        if b.count >= per {
            return false;
        }
        b.count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservation_is_atomic_and_success_refunds() {
        let l = Limiter::new();
        l.set_password_limits(2, 100, 5);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let a = l.reserve(ip, "acct", None, 0).unwrap();
        let _b = l.reserve(ip, "acct", None, 0).unwrap();
        assert_eq!(l.reserve(ip, "acct", None, 0).unwrap_err(), Refused::Limited);
        l.refund(a);
        assert!(l.reserve(ip, "acct", None, 0).is_ok());
    }

    #[test]
    fn ipv6_shares_a_slash_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        assert_eq!(address_key(a), address_key(b));
    }

    #[test]
    fn full_rate_map_refuses_new_keys() {
        let r = RateMap::new(2, 10);
        assert!(r.allow("a", 0));
        assert!(r.allow("b", 0));
        assert!(!r.allow("c", 0));
        assert!(r.allow("a", 0));
    }
}
