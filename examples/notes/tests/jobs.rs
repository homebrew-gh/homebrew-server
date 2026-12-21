//! BACKEND §16 rule 13: a job's result is written only while its lease is held, and a crashed
//! worker's job is picked up again. Ported from TimeStamp's `TestInvP2JobLeaseFencing` and
//! `TestInvP2JobRequeueSweep`.
#![allow(non_snake_case)]

mod common;
use common::*;
use homebrew_server::jobs::{commit, handler, JobError};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;

fn meta(ts: &TestServer, k: &str) -> Option<String> {
    ts.sql(|c| c.query_row("SELECT value FROM server_meta WHERE key = ?1", [k], |r| r.get(0)).ok())
}

fn job(ts: &TestServer, kind: &str) -> (String, i64, Option<String>, String) {
    ts.sql(|c| {
        c.query_row("SELECT status, attempts, leased_by, run_after_utc FROM jobs WHERE kind = ?1", [kind], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ts_TestInvP2JobLeaseFencing() {
    let started = Arc::new(Notify::new());
    let go = Arc::new(Notify::new());
    let mut app = notes::app();
    let (s2, g2) = (started.clone(), go.clone());
    app.jobs.push((
        "probe",
        handler(move |ctx| {
            let (started, go) = (s2.clone(), g2.clone());
            async move {
                started.notify_one();
                go.notified().await;
                commit(&ctx, |tx| {
                    tx.execute("INSERT INTO server_meta (key, value) VALUES ('probe_written', 'yes')", []).map_err(|e| JobError::Permanent(e.to_string()))?;
                    Ok(())
                })
                .await
            }
        }),
    ));
    let ts = Arc::new(TestServer::new(app));
    ts.enqueue("probe", json!({}));
    let bg = {
        let ts = ts.clone();
        tokio::spawn(async move { ts.run_jobs().await })
    };
    started.notified().await;
    let (status, attempts, leased_by, _) = job(&ts, "probe");
    assert_eq!((status.as_str(), attempts), ("running", 1));
    assert_eq!(leased_by.as_deref(), Some(ts.state.worker_id.as_str()));
    // The lease runs out while the job is stuck, and another worker takes it over.
    ts.advance(homebrew_server::jobs::LEASE_SECS as u64 + 1);
    let lease = homebrew_server::clock::fmt_utc(ts.state.clock.now() + time::Duration::seconds(120));
    ts.sql(|c| c.execute("UPDATE jobs SET leased_by = 'worker-b', attempts = attempts + 1, lease_expires_utc = ?1 WHERE kind = 'probe'", [&lease]).unwrap());
    go.notify_one();
    bg.await.unwrap();
    assert_eq!(meta(&ts, "probe_written"), None, "a worker that lost its lease still wrote its result");
    let (status, attempts, leased_by, _) = job(&ts, "probe");
    assert_eq!((status.as_str(), attempts, leased_by.as_deref()), ("running", 2, Some("worker-b")), "the old worker changed the new worker's job");

    // Control: with the lease held, the result is written and the job is done, once.
    let ts2 = Arc::new(TestServer::new({
        let mut app = notes::app();
        let n = Arc::new(AtomicUsize::new(0));
        app.jobs.push((
            "probe",
            handler(move |ctx| {
                let n = n.clone();
                async move {
                    n.fetch_add(1, Ordering::SeqCst);
                    commit(&ctx, |tx| {
                        tx.execute("INSERT INTO server_meta (key, value) VALUES ('probe_written', 'yes')", []).map_err(|e| JobError::Permanent(e.to_string()))?;
                        Ok(())
                    })
                    .await
                }
            }),
        ));
        app
    }));
    ts2.enqueue("probe", json!({}));
    ts2.run_jobs().await;
    assert_eq!(meta(&ts2, "probe_written").as_deref(), Some("yes"));
    assert_eq!(job(&ts2, "probe").0, "done");
    ts2.run_jobs().await;
    assert_eq!(ts2.count("SELECT count(*) FROM server_meta WHERE key = 'probe_written'"), 1);
}

#[tokio::test]
async fn ts_TestInvP2JobRequeueSweep() {
    let runs = Arc::new(AtomicUsize::new(0));
    let mut app = notes::app();
    let r2 = runs.clone();
    app.jobs.push((
        "flaky",
        handler(move |ctx| {
            let runs = r2.clone();
            async move {
                let n = runs.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    return Err(JobError::Transient(format!("try {n} at https://secret.example/token=abc")));
                }
                commit(&ctx, |_| Ok(())).await
            }
        }),
    ));
    app.jobs.push(("bad", handler(|_ctx| async move { Err(JobError::Permanent("no".into())) })));
    app.jobs.push(("crashed", handler(|ctx| async move { commit(&ctx, |_| Ok(())).await })));
    let ts = TestServer::new(app);
    // Transient failures back off: 30 s, then 60 s.
    ts.enqueue("flaky", json!({}));
    ts.run_jobs().await;
    let (status, attempts, _, after) = job(&ts, "flaky");
    assert_eq!((status.as_str(), attempts), ("queued", 1));
    let wait = homebrew_server::clock::parse_utc(&after).unwrap() - ts.state.clock.now();
    assert_eq!(wait.whole_seconds(), 30);
    ts.run_jobs().await;
    assert_eq!(runs.load(Ordering::SeqCst), 1, "a backed-off job ran early");
    ts.advance(30);
    ts.run_jobs().await;
    let (_, attempts, _, after) = job(&ts, "flaky");
    assert_eq!(attempts, 2);
    assert_eq!((homebrew_server::clock::parse_utc(&after).unwrap() - ts.state.clock.now()).whole_seconds(), 60);
    ts.advance(60);
    ts.run_jobs().await;
    assert_eq!(job(&ts, "flaky").0, "done");
    // A permanent failure stops at once.
    ts.enqueue("bad", json!({}));
    ts.run_jobs().await;
    assert_eq!((job(&ts, "bad").0.as_str(), job(&ts, "bad").1), ("failed", 1));
    // A worker that died mid-job: once its lease expires the job runs again.
    ts.enqueue("crashed", json!({}));
    let past = homebrew_server::clock::fmt_utc(ts.state.clock.now() + time::Duration::seconds(60));
    ts.sql(|c| c.execute("UPDATE jobs SET status = 'running', attempts = 1, leased_by = 'dead-worker', lease_expires_utc = ?1 WHERE kind = 'crashed'", [&past]).unwrap());
    ts.run_jobs().await;
    assert_eq!(job(&ts, "crashed").0, "running", "a job was taken from a worker whose lease is still live");
    ts.advance(61);
    ts.run_jobs().await;
    assert_eq!(job(&ts, "crashed").0, "done", "an expired lease was never picked up again");
    // ...unless it already used its attempts: then it fails rather than looping.
    ts.enqueue("crashed", json!({"again": true}));
    let past = homebrew_server::clock::fmt_utc(ts.state.clock.now() - time::Duration::seconds(1));
    ts.sql(|c| c.execute("UPDATE jobs SET status = 'running', attempts = max_attempts, leased_by = 'dead-worker', lease_expires_utc = ?1 WHERE kind = 'crashed' AND status = 'queued'", [&past]).unwrap());
    ts.run_jobs().await;
    assert_eq!(ts.count("SELECT count(*) FROM jobs WHERE kind = 'crashed' AND status = 'failed'"), 1);
    // A dedupe key queues once.
    let now = ts.state.now();
    let added: Vec<bool> = ts.sql(|c| {
        let tx = c.unchecked_transaction().unwrap();
        let a = homebrew_server::jobs::enqueue(&tx, &now, "bad", Some("k1"), &json!({}), None).unwrap();
        let b = homebrew_server::jobs::enqueue(&tx, &now, "bad", Some("k1"), &json!({}), None).unwrap();
        tx.commit().unwrap();
        vec![a, b]
    });
    assert_eq!(added, vec![true, false]);
    // An unknown kind fails, it doesn't wedge the queue.
    ts.enqueue("nosuchkind", json!({}));
    ts.run_jobs().await;
    assert_eq!(ts.count("SELECT count(*) FROM jobs WHERE kind = 'nosuchkind' AND status = 'failed'"), 1);
}

/// A job that edits a record on its own schedule signs as `job:<kind>`, goes through the same
/// version check as anyone, and reaches only what the person it acts for could change.
#[tokio::test]
async fn TestInvJobWritesSayWhichJob() {
    use homebrew_server::jobs::caller;
    use homebrew_server::records;
    let mut app = notes::app();
    app.jobs.push((
        "tidy",
        handler(|ctx| async move {
            let st = ctx.state.clone();
            let p = ctx.payload.clone();
            let kind_ctx = homebrew_server::jobs::JobCtx { state: ctx.state.clone(), id: ctx.id.clone(), kind: ctx.kind.clone(), payload: Value::Null, attempts: 1, cancel: ctx.cancel.clone() };
            commit(&ctx, move |tx| {
                let perm = |e: String| JobError::Permanent(e);
                let who = caller(tx, &kind_ctx, p["as"].as_str().unwrap()).map_err(|e| perm(e.to_string()))?.ok_or_else(|| perm("no such person".into()))?;
                let h = homebrew_server::accounts::household_tx(tx, &who, "home").map_err(|e| perm(e.public_text()))?;
                let rt = st.app.record("note").unwrap();
                let rec = records::visible_in(tx, &who, &h, rt, p["id"].as_str().unwrap()).map_err(|e| perm(e.public_text()))?;
                records::edit(tx, &st, &who, &h, rt, &rec, json!({"body": "tidied"}).as_object().unwrap().clone(), p["version"].as_i64().unwrap()).map_err(|e| perm(e.public_text()))?;
                Ok(())
            })
            .await
        }),
    ));
    let ts = TestServer::new(app);
    let (owner, member) = (ts.person("olive", false), ts.person("max", false));
    let home = ts.household("home", &owner);
    ts.join(&home, &member, "contributor");
    let n = note(&ts, &owner, "home", "t", "private").await;
    let get = || async { ts.get(&format!("/api/v1/households/home/notes/{}", id(&n)), b(&owner)).await.json };
    let last_error = || ts.sql(|c| c.query_row("SELECT last_error FROM jobs WHERE kind = 'tidy' ORDER BY rowid DESC LIMIT 1", [], |r| r.get::<_, Option<String>>(0)).unwrap());
    ts.enqueue("tidy", json!({"as": owner.id, "id": id(&n), "version": 1}));
    ts.run_jobs().await;
    let g = get().await;
    assert_eq!((g["body"].clone(), g["updated_by"].clone(), g["created_by"].clone()), (json!("tidied"), json!("job:tidy"), json!(format!("user:{}", owner.id))), "{:?}", last_error());
    // Stale: a newer edit is never overwritten.
    let r = ts.patch(&format!("/api/v1/households/home/notes/{}", id(&n)), b(&owner), &json!({"expected_version": 2, "body": "mine"})).await;
    assert_eq!((r.code(), r.json["updated_by"].clone()), (200, json!(format!("user:{}", owner.id))));
    ts.enqueue("tidy", json!({"as": owner.id, "id": id(&n), "version": 2}));
    ts.run_jobs().await;
    assert_eq!((get().await["body"].clone(), last_error().as_deref()), (json!("mine"), Some("conflict")));
    // Acting for someone who can't see the record finds nothing.
    ts.enqueue("tidy", json!({"as": member.id, "id": id(&n), "version": 3}));
    ts.run_jobs().await;
    assert_eq!((get().await["body"].clone(), last_error().as_deref()), (json!("mine"), Some("not found")));
}

/// Rule 5 for jobs: when a job's part of `commit` fails after writing something, none of it stays,
/// and the job is retried or failed as its error says. The next try writes it all, once.
#[tokio::test]
async fn TestInvJobFailedCommitLeavesNothing() {
    for transient in [true, false] {
        let runs = Arc::new(AtomicUsize::new(0));
        let mut app = notes::app();
        let r2 = runs.clone();
        app.jobs.push((
            "half",
            handler(move |ctx| {
                let first = r2.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    commit(&ctx, move |tx| {
                        tx.execute("INSERT INTO server_meta (key, value) VALUES ('half_written', 'yes')", []).map_err(|e| JobError::Permanent(e.to_string()))?;
                        match (first, transient) {
                            (false, _) => Ok(()),
                            (true, true) => Err(JobError::Transient("broke half way".into())),
                            (true, false) => Err(JobError::Permanent("broke half way".into())),
                        }
                    })
                    .await
                }
            }),
        ));
        let ts = TestServer::new(app);
        ts.enqueue("half", json!({}));
        ts.run_jobs().await;
        assert_eq!(meta(&ts, "half_written"), None, "a job that failed part way kept what it had written");
        let (status, attempts, leased_by, _) = job(&ts, "half");
        assert_eq!((status.as_str(), attempts, leased_by), (if transient { "queued" } else { "failed" }, 1, None));
        let error: String = ts.sql(|c| c.query_row("SELECT last_error FROM jobs WHERE kind = 'half'", [], |r| r.get(0)).unwrap());
        assert_eq!(error, "broke half way", "the job's own error is kept");
        ts.advance(3600);
        ts.run_jobs().await;
        assert_eq!(meta(&ts, "half_written").is_some(), transient);
        assert_eq!(runs.load(Ordering::SeqCst), 1 + transient as usize);
    }
}
