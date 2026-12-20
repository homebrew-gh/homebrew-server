//! The app description each server hands the crate, and the shared state every handler gets.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;

use crate::auth::limiter::Limiter;
use crate::auth::nip98::ReplayMemory;
use crate::clock::Clock;
use crate::config::Config;
use crate::data::DataDir;
use crate::db::{Db, Migration};
use crate::jobs::JobHandler;
use crate::mcp::McpTool;
use crate::notify::Mailer;
use crate::outbound::Outbound;
use crate::records::{EditPolicy, RecordType};
use crate::routes::RouteTable;
use crate::secrets::Secrets;

/// A daily or periodic job producer, run by the scheduler each pass (B §12).
pub type SchedulerProducer =
    Arc<dyn Fn(&State, &rusqlite::Transaction<'_>, time::OffsetDateTime) -> rusqlite::Result<()> + Send + Sync>;

/// An app's own consistency check for `check`: one line per problem found (none: all good).
pub type AppCheck = Arc<dyn Fn(&State, &rusqlite::Connection) -> rusqlite::Result<Vec<String>> + Send + Sync>;

/// Everything an app tells the crate about itself.
pub struct App {
    /// Short name: refs (`<name>:<type>:<id>`), cookies, env prefix, file names.
    pub name: &'static str,
    pub version: &'static str,
    /// Interop contract version reported by `/health`.
    pub contract: &'static str,
    pub migrations: &'static [Migration],
    pub records: Vec<RecordType>,
    pub edit_policy: EditPolicy,
    /// The app's own routes.
    pub routes: Option<Arc<dyn Fn(&mut RouteTable) + Send + Sync>>,
    pub jobs: Vec<(&'static str, JobHandler)>,
    /// Notification events the app sends (`backup_failure` is the crate's own).
    pub events: Vec<&'static str>,
    pub mcp_tools: Vec<McpTool>,
    pub scheduler: Vec<SchedulerProducer>,
    /// A page path for a record's card URL: `/{household}/{plural}/{id}` unless the app says.
    pub card_url: Option<Arc<dyn Fn(&str, &RecordType, &crate::records::Record) -> String + Send + Sync>>,
    /// `(table, column)` pairs naming files by sha256, so cleanup keeps what is used.
    pub file_refs: Vec<(&'static str, &'static str)>,
    /// Extra checks `check` runs after the crate's own (B §13).
    pub checks: Vec<AppCheck>,
}

impl App {
    pub fn new(name: &'static str, version: &'static str, migrations: &'static [Migration]) -> Self {
        App {
            name,
            version,
            contract: "0",
            migrations,
            records: vec![],
            edit_policy: EditPolicy::OwnerOnly,
            routes: None,
            jobs: vec![],
            events: vec![],
            mcp_tools: vec![],
            scheduler: vec![],
            card_url: None,
            file_refs: vec![],
            checks: vec![],
        }
    }

    pub fn record(&self, name: &str) -> Option<&RecordType> {
        self.records.iter().find(|r| r.name == name)
    }

    pub fn record_by_plural(&self, plural: &str) -> Option<&RecordType> {
        self.records.iter().find(|r| r.plural == plural)
    }
}

pub struct Inner {
    pub cfg: Config,
    pub app: App,
    pub db: Db,
    pub data: Option<DataDir>,
    pub clock: Clock,
    pub secrets: Secrets,
    pub limiter: Limiter,
    pub replay: ReplayMemory,
    /// Unix time the server started; NIP-98 events signed before it are refused.
    pub started_unix: i64,
    pub mailer: Mailer,
    pub outbound: Outbound,
    pub jobs: HashMap<&'static str, JobHandler>,
    pub worker_id: String,
    /// Backlink notices per token per minute.
    pub backlink_rate: crate::auth::limiter::RateMap,
    /// The finished router, for MCP's in-process route calls. (Taken out on test restarts, to
    /// break the state → router → state cycle so the data lock is released.)
    pub router: std::sync::Mutex<Option<Router>>,
}

#[derive(Clone)]
pub struct State(pub Arc<Inner>);

impl std::ops::Deref for State {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl State {
    pub fn now(&self) -> String {
        self.clock.now_utc_string()
    }

    pub fn app_name(&self) -> &'static str {
        self.app.name
    }

    /// `<app>:<type>:<id>`
    pub fn ref_of(&self, rt: &str, id: &str) -> String {
        format!("{}:{}:{}", self.app.name, rt, id)
    }
}

/// Build the HTTP router for this state: the crate's routes, then the app's, behind the guard.
pub fn router(state: &State) -> (Router, Vec<crate::routes::RouteEntry>) {
    let mut table = RouteTable::new(state.clone());
    crate::routes::register_common(&mut table);
    crate::accounts::register(&mut table);
    crate::auth::routes::register(&mut table);
    crate::records::register(&mut table);
    crate::feed::register(&mut table);
    crate::drafts::register(&mut table);
    crate::interop::register(&mut table);
    crate::files::register(&mut table);
    crate::notify::register(&mut table);
    crate::secrets::register(&mut table);
    crate::mcp::register(&mut table);
    if let Some(f) = state.app.routes.clone() {
        f(&mut table);
    }
    table.finish()
}

/// Build a server's state from an app description, config and (normally) its locked data folder.
/// With `data = None` the database lives in memory-backed temp storage at `db_path` (tests only).
pub fn build(app: App, cfg: Config, data: Option<DataDir>, clock: Clock) -> Result<State, String> {
    if !crate::jobs::valid_timezone(&cfg.timezone) {
        return Err(format!("unknown time zone {:?}", cfg.timezone));
    }
    let data = data.ok_or("a data folder is required")?;
    let db = Db::open(&data.db_path(), app.name, app.migrations, Some(&data.backups())).map_err(|e| e.to_string())?;
    db.with_conn(|c| -> Result<(), String> {
        let tx = c.unchecked_transaction().map_err(|e| e.to_string())?;
        crate::records::check_tables(&tx, &app.records)?;
        tx.rollback().map_err(|e| e.to_string())
    })?;
    // A key that can't be read fails closed, not down: stored secrets need re-entry and nothing
    // new can be sealed, but everything else keeps working (TS §10.1). The file is left alone.
    let secrets = match db.with_conn(|c| Secrets::load(app.name, &data.secrets(), c)) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("secrets/server.key can't be used ({e}); stored secrets are unavailable until it is fixed");
            Secrets::none(app.name)
        }
    };
    let (cred, ch) = db.with_conn(|c| crate::secrets::undecryptable(&secrets, c));
    if cred + ch > 0 {
        tracing::warn!("{cred} stored credentials and {ch} notification channels can't be decrypted and need re-entry");
    }
    let mut jobs: HashMap<&'static str, JobHandler> = crate::jobs::builtin().into_iter().collect();
    for (k, h) in &app.jobs {
        if jobs.insert(k, h.clone()).is_some() {
            return Err(format!("job kind {k} registered twice"));
        }
    }
    let started = clock.unix();
    let outbound = Outbound::new(crate::outbound::Allow::parse(&cfg.outbound_allow));
    let mailer = Mailer::new(cfg.smtp.clone());
    Ok(State(Arc::new(Inner {
        app,
        db,
        data: Some(data),
        clock,
        secrets,
        limiter: Limiter::new(),
        replay: ReplayMemory::default(),
        started_unix: started,
        mailer,
        outbound,
        jobs,
        worker_id: crate::util::new_id(),
        backlink_rate: crate::auth::limiter::RateMap::new(32_768, 60),
        router: std::sync::Mutex::new(None),
        cfg,
    })))
}

/// Run the HTTP server, the job worker and the scheduler until Ctrl-C or SIGTERM.
pub async fn serve(state: State) -> std::io::Result<()> {
    let (router, _) = router(&state);
    let listener = tokio::net::TcpListener::bind(state.cfg.listen).await?;
    tracing::info!("{} {} listening on {} ({})", state.app.name, state.app.version, state.cfg.listen, state.cfg.public_url);
    let shutdown = tokio_util::sync::CancellationToken::new();
    let w = tokio::spawn(crate::jobs::worker(state.clone(), shutdown.clone()));
    let sc = tokio::spawn(crate::jobs::scheduler(state.clone(), shutdown.clone()));
    let sd = shutdown.clone();
    axum::serve(listener, router.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .with_graceful_shutdown(async move {
            let ctrl_c = tokio::signal::ctrl_c();
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
            tokio::select! {
                _ = ctrl_c => {},
                _ = term.recv() => {},
            }
            sd.cancel();
        })
        .await?;
    shutdown.cancel();
    let _ = w.await;
    let _ = sc.await;
    Ok(())
}
