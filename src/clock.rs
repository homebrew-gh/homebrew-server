//! Time, with a seam tests can move (TS §10.8).

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// The server's clock. `Clock::system()` in production; tests use `Clock::fake()` and `advance`.
#[derive(Clone, Debug)]
pub struct Clock {
    offset_ms: Arc<AtomicI64>,
    fixed_ms: Option<Arc<AtomicI64>>,
}

impl Default for Clock {
    fn default() -> Self {
        Self::system()
    }
}

impl Clock {
    pub fn system() -> Self {
        Clock { offset_ms: Arc::new(AtomicI64::new(0)), fixed_ms: None }
    }

    /// A clock frozen at the real current time until advanced.
    pub fn fake() -> Self {
        let now = OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
        Clock { offset_ms: Arc::new(AtomicI64::new(0)), fixed_ms: Some(Arc::new(AtomicI64::new(now as i64))) }
    }

    pub fn now(&self) -> OffsetDateTime {
        let ms = match &self.fixed_ms {
            Some(f) => f.load(Ordering::SeqCst),
            None => (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64,
        } + self.offset_ms.load(Ordering::SeqCst);
        OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000).expect("clock in range")
    }

    pub fn now_utc_string(&self) -> String {
        fmt_utc(self.now())
    }

    pub fn unix(&self) -> i64 {
        self.now().unix_timestamp()
    }

    pub fn advance(&self, d: std::time::Duration) {
        self.offset_ms.fetch_add(d.as_millis() as i64, Ordering::SeqCst);
    }
}

/// ISO 8601 UTC with `Z` and millisecond precision, so strings sort as times.
pub fn fmt_utc(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

/// A client's timestamp, strictly: `YYYY-MM-DDTHH:MM:SS`, an optional fraction of one to three
/// digits, and `Z`. Returned in [`fmt_utc`]'s one form, so stored text sorts as time.
pub fn normalize_utc(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let frac_ok = match b.len() {
        20 => true,
        22..=24 => b[19] == b'.' && b[20..b.len() - 1].iter().all(u8::is_ascii_digit),
        _ => false,
    };
    // The parser takes `t`, `z`, offsets and leap seconds; none of them is this form.
    if !frac_ok || !s.is_ascii() || b[10] != b'T' || b[b.len() - 1] != b'Z' || &s[17..19] > "59" {
        return None;
    }
    parse_utc(s).map(fmt_utc)
}

pub fn parse_utc(s: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s, &Rfc3339).ok()
}
