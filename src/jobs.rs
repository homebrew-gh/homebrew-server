//! The job queue and scheduler (B §12; TS §10.2, §10.9).
//!
//! Claim in one short transaction; a 2-minute lease renewed every 40 s; a lost lease cancels the
//! handler; the result commits in one transaction fenced on `status = 'running' AND leased_by = me`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::db::DbError;
use crate::server::State;

pub const LEASE_SECS: i64 = 120;
pub const HEARTBEAT_SECS: u64 = 40;

#[derive(Debug)]
pub enum JobError {
    /// Retried with back-off until `max_attempts`.
    Transient(String),
    /// Fails at once.
    Permanent(String),
}

pub struct JobCtx {
    pub state: State,
    pub id: String,
    pub kind: String,
    pub payload: Value,
    pub attempts: i64,
    pub cancel: CancellationToken,
}

pub type JobFuture = Pin<Box<dyn Future<Output = Result<(), JobError>> + Send>>;
pub type JobHandler = Arc<dyn Fn(JobCtx) -> JobFuture + Send + Sync>;

/// Wrap an async fn as a handler.
pub fn handler<F, Fut>(f: F) -> JobHandler
where
    F: Fn(JobCtx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), JobError>> + Send + 'static,
{
    Arc::new(move |c| Box::pin(f(c)))
}

/// Queue a job. A `dedupe_key` already queued or running makes this a no-op.
pub fn enqueue(
    tx: &Transaction<'_>,
    now: &str,
    kind: &str,
    dedupe_key: Option<&str>,
    payload: &Value,
    run_after: Option<&str>,
) -> rusqlite::Result<bool> {
    let n = tx.execute(
        "INSERT OR IGNORE INTO jobs (id, kind, dedupe_key, payload_json, run_after_utc, created_utc) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![crate::util::new_id(), kind, dedupe_key, payload.to_string(), run_after.unwrap_or(now), now],
    )?;
    Ok(n == 1)
}

/// Whether a job with this `dedupe_key` exists in any status.
pub fn exists(tx: &Transaction<'_>, dedupe_key: &str) -> rusqlite::Result<bool> {
    Ok(tx.query_row("SELECT 1 FROM jobs WHERE dedupe_key = ?1 LIMIT 1", [dedupe_key], |_| Ok(())).optional()?.is_some())
}

struct Claimed {
    id: String,
    kind: String,
    payload: String,
    attempts: i64,
}

async fn claim(s: &State) -> Result<Option<Claimed>, DbError> {
    let me = s.worker_id.clone();
    let now_t = s.clock.now();
    let now = crate::clock::fmt_utc(now_t);
    let lease = crate::clock::fmt_utc(now_t + time::Duration::seconds(LEASE_SECS));
    s.db
        .write(move |tx| -> Result<Option<Claimed>, DbError> {
            tx.execute(
                "UPDATE jobs SET status = 'failed', leased_by = NULL, lease_expires_utc = NULL, last_error = 'lease expired after max_attempts', finished_utc = ?1
                 WHERE status = 'running' AND lease_expires_utc <= ?1 AND attempts >= max_attempts",
                [&now],
            )?;
            let row: Option<(String, String, String, i64)> = tx
                .query_row(
                    "SELECT id, kind, payload_json, attempts FROM jobs
                     WHERE (status = 'queued' AND run_after_utc <= ?1) OR (status = 'running' AND lease_expires_utc <= ?1)
                     ORDER BY run_after_utc, created_utc, id LIMIT 1",
                    [&now],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((id, kind, payload, attempts)) = row else { return Ok(None) };
            tx.execute(
                "UPDATE jobs SET status = 'running', attempts = attempts + 1, leased_by = ?2, lease_expires_utc = ?3 WHERE id = ?1",
                params![id, me, lease],
            )?;
            Ok(Some(Claimed { id, kind, payload, attempts: attempts + 1 }))
        })
        .await
}

/// Why a job's commit rolled back.
enum NotCommitted {
    /// The job's own part failed.
    Job(JobError),
    /// The lease is gone, or the database refused.
    Db(DbError),
}
impl From<DbError> for NotCommitted {
    fn from(e: DbError) -> Self {
        NotCommitted::Db(e)
    }
}
impl From<rusqlite::Error> for NotCommitted {
    fn from(e: rusqlite::Error) -> Self {
        NotCommitted::Db(e.into())
    }
}

/// Commit a job's result fenced on its lease: `f` runs in the same transaction that marks the job
/// done. If the lease is gone or `f` fails, nothing is written.
pub async fn commit<T, F>(ctx: &JobCtx, f: F) -> Result<T, JobError>
where
    T: Send + 'static,
    F: FnOnce(&Transaction<'_>) -> Result<T, JobError> + Send + 'static,
{
    let s = ctx.state.clone();
    let id = ctx.id.clone();
    let me = s.worker_id.clone();
    let now = s.now();
    let r = s
        .db
        .write(move |tx| -> Result<T, NotCommitted> {
            let held: bool = tx
                .query_row(
                    "SELECT 1 FROM jobs WHERE id = ?1 AND status = 'running' AND leased_by = ?2 AND lease_expires_utc > ?3",
                    params![id, me, now],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            if !held {
                return Err(DbError::Other("lease lost".into()).into());
            }
            let out = f(tx).map_err(NotCommitted::Job)?;
            let n = tx.execute(
                "UPDATE jobs SET status = 'done', leased_by = NULL, lease_expires_utc = NULL, finished_utc = ?3 WHERE id = ?1 AND status = 'running' AND leased_by = ?2",
                params![id, me, now],
            )?;
            if n != 1 {
                return Err(DbError::Other("lease lost".into()).into());
            }
            Ok(out)
        })
        .await;
    r.map_err(|e| match e {
        NotCommitted::Job(e) => e,
        NotCommitted::Db(e) => JobError::Permanent(format!("commit: {e}")),
    })
}

/// The caller for record writes a job makes on its own schedule: it reaches what the person
/// `user_id` could change, and signs as `job:<kind>`. `None` if the account isn't active or the
/// kind isn't registered.
pub fn caller(tx: &Transaction<'_>, ctx: &JobCtx, user_id: &str) -> rusqlite::Result<Option<crate::auth::Caller>> {
    let Some((kind, _)) = ctx.state.jobs.get_key_value(ctx.kind.as_str()) else { return Ok(None) };
    Ok(crate::backup::person_caller(tx, user_id)?.map(|c| crate::auth::Caller { kind: crate::auth::CallerKind::Job(kind), ..c }))
}

fn backoff(attempts: i64) -> i64 {
    let exp = (attempts - 1).clamp(0, 20) as u32;
    (30i64.saturating_mul(2i64.saturating_pow(exp))).min(3600)
}

async fn finish(s: &State, id: &str, result: Result<(), JobError>) {
    let me = s.worker_id.clone();
    let id = id.to_string();
    let now_t = s.clock.now();
    let now = crate::clock::fmt_utc(now_t);
    let _ = s
        .db
        .write(move |tx| -> Result<(), DbError> {
            let row: Option<(i64, i64)> = tx
                .query_row("SELECT attempts, max_attempts FROM jobs WHERE id = ?1 AND status = 'running' AND leased_by = ?2", params![id, me], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let Some((attempts, max)) = row else { return Ok(()) };
            match result {
                Ok(()) => {
                    tx.execute(
                        "UPDATE jobs SET status = 'done', leased_by = NULL, lease_expires_utc = NULL, finished_utc = ?2 WHERE id = ?1",
                        params![id, now],
                    )?;
                }
                Err(JobError::Transient(e)) if attempts < max => {
                    let next = crate::clock::fmt_utc(now_t + time::Duration::seconds(backoff(attempts)));
                    tx.execute(
                        "UPDATE jobs SET status = 'queued', leased_by = NULL, lease_expires_utc = NULL, last_error = ?2, run_after_utc = ?3 WHERE id = ?1",
                        params![id, truncate(&e), next],
                    )?;
                }
                Err(JobError::Transient(e)) | Err(JobError::Permanent(e)) => {
                    tx.execute(
                        "UPDATE jobs SET status = 'failed', leased_by = NULL, lease_expires_utc = NULL, last_error = ?2, finished_utc = ?3 WHERE id = ?1",
                        params![id, truncate(&e), now],
                    )?;
                }
            }
            Ok(())
        })
        .await;
}

fn truncate(s: &str) -> String {
    s.chars().take(500).collect()
}

/// Run one claimed job to completion, with its heartbeat.
async fn run_one(s: &State, c: Claimed) {
    let Some(h) = s.jobs.get(c.kind.as_str()).cloned() else {
        finish(s, &c.id, Err(JobError::Permanent("unknown kind".into()))).await;
        return;
    };
    let cancel = CancellationToken::new();
    let hb = {
        let s = s.clone();
        let id = c.id.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(HEARTBEAT_SECS)) => {}
                }
                let me = s.worker_id.clone();
                let id2 = id.clone();
                let lease = crate::clock::fmt_utc(s.clock.now() + time::Duration::seconds(LEASE_SECS));
                let n = s
                    .db
                    .write(move |tx| -> Result<usize, DbError> {
                        Ok(tx.execute(
                            "UPDATE jobs SET lease_expires_utc = ?3 WHERE id = ?1 AND status = 'running' AND leased_by = ?2",
                            params![id2, me, lease],
                        )?)
                    })
                    .await
                    .unwrap_or(0);
                if n == 0 {
                    cancel.cancel();
                    return;
                }
            }
        })
    };
    let payload = serde_json::from_str(&c.payload).unwrap_or(Value::Null);
    let ctx = JobCtx { state: s.clone(), id: c.id.clone(), kind: c.kind.clone(), payload, attempts: c.attempts, cancel: cancel.clone() };
    let fut = h(ctx);
    let result = tokio::select! {
        r = fut => r,
        _ = cancel.cancelled() => Err(JobError::Transient("lease lost".into())),
    };
    cancel.cancel();
    let _ = hb.await;
    finish(s, &c.id, result).await;
}

/// Test seam (TS §10.8): run the worker until no job is eligible now.
pub async fn run_until_idle(s: &State) -> Result<(), DbError> {
    while let Some(c) = claim(s).await? {
        run_one(s, c).await;
    }
    Ok(())
}

/// The worker loop, for `serve`.
pub async fn worker(s: State, shutdown: CancellationToken) {
    loop {
        match claim(&s).await {
            Ok(Some(c)) => run_one(&s, c).await,
            Ok(None) => {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
            }
            Err(e) => {
                tracing::error!("job claim failed: {e}");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
        if shutdown.is_cancelled() {
            return;
        }
    }
}

// ---- Time zone and scheduler ----

/// The time zone name is known (an unknown one stops `serve`).
pub fn valid_timezone(name: &str) -> bool {
    name.is_empty() || jiff::tz::TimeZone::get(name).is_ok()
}

/// The machine's zone: `TZ`, else where `/etc/localtime` points under `zoneinfo/`, else UTC.
pub fn machine_timezone() -> String {
    if let Ok(tz) = std::env::var("TZ") {
        if !tz.is_empty() && valid_timezone(&tz) {
            return tz;
        }
    }
    if let Ok(p) = std::fs::read_link("/etc/localtime") {
        let s = p.to_string_lossy().to_string();
        if let Some(i) = s.find("zoneinfo/") {
            let z = &s[i + 9..];
            if valid_timezone(z) {
                return z.to_string();
            }
        }
    }
    "UTC".into()
}

/// `now` with the home zone's offset at that instant.
pub fn to_home_zone(tz: &str, now: time::OffsetDateTime) -> time::OffsetDateTime {
    if tz.is_empty() || tz == "UTC" {
        return now;
    }
    let Ok(zone) = jiff::tz::TimeZone::get(tz) else { return now };
    let Ok(ts) = jiff::Timestamp::from_second(now.unix_timestamp()) else { return now };
    let off = zone.to_offset(ts).seconds();
    match time::UtcOffset::from_whole_seconds(off) {
        Ok(o) => now.to_offset(o),
        Err(_) => now,
    }
}

/// One scheduler pass (TS §10.9 `RunSchedulerOnce`): the crate's daily jobs, then the app's producers.
pub async fn scheduler_once(s: &State) -> Result<(), DbError> {
    let st = s.clone();
    s.db
        .write(move |tx| -> Result<(), DbError> {
            let now = st.clock.now();
            let nows = crate::clock::fmt_utc(now);
            let today = st.today();
            enqueue(tx, &nows, "backup_db", Some(&format!("backup_db:{today}")), &serde_json::json!({"date": today}), None)?;
            enqueue(tx, &nows, "cleanup", Some(&format!("cleanup:{today}")), &serde_json::json!({}), None)?;
            for p in &st.app.scheduler {
                p(&st, tx, now)?;
            }
            Ok(())
        })
        .await
}

pub async fn scheduler(s: State, shutdown: CancellationToken) {
    loop {
        if let Err(e) = scheduler_once(&s).await {
            tracing::error!("scheduler pass failed: {e}");
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
        }
    }
}

/// The crate's built-in job kinds.
pub fn builtin() -> Vec<(&'static str, JobHandler)> {
    vec![
        ("backup_db", handler(crate::backup::backup_job)),
        ("cleanup", handler(cleanup_job)),
        ("notify", handler(crate::notify::notify_job)),
    ]
}

/// Daily cleanup: expired challenges, pairings and sessions; old finished jobs; unclaimed uploads
/// and unreferenced files; stale backlink notices; email-send history.
async fn cleanup_job(ctx: JobCtx) -> Result<(), JobError> {
    let s = ctx.state.clone();
    let now_t = s.clock.now();
    let now = crate::clock::fmt_utc(now_t);
    let day_ago = crate::clock::fmt_utc(now_t - time::Duration::days(1));
    let month_ago = crate::clock::fmt_utc(now_t - time::Duration::days(30));
    let orphans: Vec<String> = commit(&ctx, move |tx| {
        let run = |sql: &str, p: &[&dyn rusqlite::ToSql]| tx.execute(sql, p).map_err(|e| JobError::Transient(e.to_string()));
        run("DELETE FROM auth_challenges WHERE expires_utc <= ?1", &[&now])?;
        run("DELETE FROM device_pairings WHERE expires_utc <= ?1 AND status <> 'claimed'", &[&now])?;
        run("DELETE FROM auth_tokens WHERE expires_utc IS NOT NULL AND expires_utc <= ?1", &[&now])?;
        run("DELETE FROM trusted_devices WHERE expires_utc <= ?1", &[&now])?;
        run("DELETE FROM jobs WHERE status IN ('done', 'failed') AND finished_utc <= ?1", &[&month_ago])?;
        run("DELETE FROM email_sends WHERE sent_utc <= ?1", &[&day_ago])?;
        run("DELETE FROM record_backlinks WHERE received_utc <= ?1", &[&month_ago])?;
        run("DELETE FROM file_uploads WHERE uploaded_utc <= ?1", &[&day_ago])?;
        crate::files::orphans(tx, &s).map_err(|e| JobError::Transient(e.to_string()))
    })
    .await?;
    for sha in orphans {
        crate::files::remove_blob(&ctx.state, &sha);
    }
    ctx.state.limiter.sweep(ctx.state.clock.unix());
    Ok(())
}
