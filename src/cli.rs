//! The command line every app has (B §13): `serve`, `bootstrap`, `check`, `backup`, `restore`,
//! `export`, `reclaim <username>`, `secrets rotate-key`, `mcp`. Flags in any order; every command
//! takes the data lock; a data path that doesn't exist is refused with no side effects.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::{params, OptionalExtension};

use crate::clock::Clock;
use crate::config::Config;
use crate::data::DataDir;
use crate::server::{App, State};

/// Parsed arguments: positional words and `--flag value` / `--flag=value` / `--switch`.
#[derive(Debug, Default, Clone)]
pub struct Args {
    pub words: Vec<String>,
    pub flags: BTreeMap<String, String>,
}

/// Flags that take no value.
const SWITCHES: &[&str] = &["password-stdin", "help", "json"];

impl Args {
    pub fn parse(argv: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut a = Args::default();
        let mut it = argv.into_iter().peekable();
        while let Some(w) = it.next() {
            if let Some(f) = w.strip_prefix("--") {
                if let Some((k, v)) = f.split_once('=') {
                    a.flags.insert(k.to_string(), v.to_string());
                } else if SWITCHES.contains(&f) {
                    a.flags.insert(f.to_string(), "true".into());
                } else {
                    let v = it.next().ok_or_else(|| format!("--{f} needs a value"))?;
                    a.flags.insert(f.to_string(), v);
                }
            } else {
                a.words.push(w);
            }
        }
        Ok(a)
    }

    pub fn flag(&self, k: &str) -> Option<&str> {
        self.flags.get(k).map(String::as_str)
    }

    pub fn has(&self, k: &str) -> bool {
        self.flags.contains_key(k)
    }
}

/// An app's own subcommand: gets the built state and the arguments.
pub type AppCommand = Arc<dyn Fn(State, Args) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>> + Send + Sync>;

pub const USAGE: &str = "commands: serve | bootstrap --username U (--npub N | --password-stdin) [--household SLUG --title T] | check | backup | restore --from FILE | export --username U --out DIR | reclaim USERNAME | secrets rotate-key | mcp\nevery command takes --data DIR (or <APP>_DATA)";

/// Resolve and open the data folder: `--data`, else `<APP>_DATA`. Refuses a missing path before
/// touching anything.
fn open_data(app: &str, args: &Args, cfg: &Config) -> Result<DataDir, String> {
    let path = args.flag("data").map(PathBuf::from).or_else(|| cfg.data.clone()).ok_or("--data is required")?;
    if !path.exists() {
        return Err(format!("data folder {} does not exist", path.display()));
    }
    DataDir::open(&path, app).map_err(|e| e.to_string())
}

fn config(app: &str, args: &Args) -> Result<Config, String> {
    let mut cfg = Config::for_app(app);
    cfg.apply_env()?;
    if let Some(v) = args.flag("listen") {
        cfg.listen = v.parse().map_err(|_| "--listen is not an address")?;
    }
    if let Some(v) = args.flag("public-url") {
        cfg.public_url = v.trim_end_matches('/').to_string();
    }
    if let Some(v) = args.flag("web-root") {
        cfg.web_root = Some(PathBuf::from(v));
    }
    if let Some(v) = args.flag("timezone") {
        cfg.timezone = v.to_string();
    }
    if cfg.timezone.is_empty() {
        cfg.timezone = crate::jobs::machine_timezone();
    }
    Ok(cfg)
}

/// Run the command line. Returns the process exit code.
pub async fn main(make_app: impl Fn() -> App, extra: Vec<(&'static str, AppCommand)>) -> i32 {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).with_writer(std::io::stderr).try_init();
    match run(make_app, extra, std::env::args().skip(1)).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

pub async fn run(make_app: impl Fn() -> App, extra: Vec<(&'static str, AppCommand)>, argv: impl IntoIterator<Item = String>) -> Result<(), String> {
    let args = Args::parse(argv)?;
    let app = make_app();
    let name = app.name;
    if args.has("help") || args.words.is_empty() {
        println!("{name} {}\n{USAGE}", app.version);
        return Ok(());
    }
    let cfg = config(name, &args)?;
    let cmd = args.words[0].clone();
    let known = ["serve", "bootstrap", "check", "backup", "restore", "export", "reclaim", "secrets", "mcp"];
    let extra_cmd = extra.iter().find(|(n, _)| *n == cmd).map(|(_, f)| f.clone());
    if !known.contains(&cmd.as_str()) && extra_cmd.is_none() {
        return Err(format!("unknown command {cmd}\n{USAGE}"));
    }
    let data = open_data(name, &args, &cfg)?;
    if cmd == "restore" {
        let from = args.flag("from").or(args.words.get(1).map(String::as_str)).ok_or("restore needs --from FILE")?;
        crate::backup::restore(&data, &PathBuf::from(from))?;
        println!("restored; clients will resync");
        return Ok(());
    }
    if cmd == "secrets" {
        if args.words.get(1).map(String::as_str) != Some("rotate-key") {
            return Err("usage: secrets rotate-key --data DIR".into());
        }
        let mut c = rusqlite::Connection::open(data.db_path()).map_err(|e| e.to_string())?;
        let n = crate::secrets::rotate(name, &data.secrets(), &mut c)?;
        println!("rotated the server key; re-encrypted {n} secrets");
        return Ok(());
    }
    let state = crate::server::build(app, cfg, Some(data), Clock::system())?;
    match cmd.as_str() {
        "serve" => crate::server::serve(state).await.map_err(|e| e.to_string()),
        "check" => {
            let (lines, ok) = crate::backup::check(&state);
            for l in lines {
                println!("{l}");
            }
            if ok {
                Ok(())
            } else {
                Err("check found problems".into())
            }
        }
        "backup" => {
            let s2 = state.clone();
            let p = tokio::task::spawn_blocking(move || crate::backup::backup_manual(&s2))
            .await
            .map_err(|e| e.to_string())??;
            println!("{}", p.display());
            Ok(())
        }
        "export" => {
            let u = args.flag("username").or(args.words.get(1).map(String::as_str)).ok_or("export needs --username")?;
            let out = args.flag("out").ok_or("export needs --out DIR")?;
            let n = crate::backup::export(&state, u, &PathBuf::from(out)).await?;
            println!("exported to {out} with {n} files");
            Ok(())
        }
        "reclaim" => {
            let u = args.words.get(1).map(String::as_str).or(args.flag("username")).ok_or("reclaim needs a username")?;
            let link = reclaim(&state, u).await?;
            println!("One-time link (valid 24 hours): {link}");
            Ok(())
        }
        "bootstrap" => bootstrap(&state, &args).await,
        "mcp" => {
            let tok = std::env::var(format!("{}_MCP_TOKEN", name.to_ascii_uppercase())).map_err(|_| format!("set {}_MCP_TOKEN to an mcp token", name.to_ascii_uppercase()))?;
            let _ = crate::server::router(&state);
            crate::mcp::stdio(state, tok).await.map_err(|e| e.to_string())
        }
        _ => {
            let f = extra_cmd.expect("checked");
            f(state, args).await
        }
    }
}

/// Give an account a way in again: revoke its sessions, tokens and trusted devices and print a
/// one-time password link (B §13; TS INVARIANTS rule 19).
pub async fn reclaim(s: &State, username: &str) -> Result<String, String> {
    let st = s.clone();
    let u = username.to_string();
    s.db
        .write(move |tx| -> Result<String, crate::util::Msg> {
            let uid: String = tx
                .query_row("SELECT id FROM users WHERE username = ?1", [&u], |r| r.get(0))
                .optional()
                .map_err(|e| e.to_string())?
                .ok_or("no such user")?;
            tx.execute("DELETE FROM auth_tokens WHERE user_id = ?1", [&uid]).map_err(|e| e.to_string())?;
            tx.execute("DELETE FROM trusted_devices WHERE user_id = ?1", [&uid]).map_err(|e| e.to_string())?;
            let secret = crate::util::random_secret();
            let exp = crate::clock::fmt_utc(st.clock.now() + time::Duration::hours(24));
            tx.execute(
                "INSERT INTO auth_challenges (challenge, purpose, user_id, expires_utc) VALUES (?1, 'password_reset', ?2, ?3)",
                params![crate::util::secret_hash(&secret), uid, exp],
            )
            .map_err(|e| e.to_string())?;
            Ok(format!("{}/reset-password#token={secret}", st.cfg.public_url))
        })
        .await.map_err(|e| e.0)
}

/// The first admin (and, optionally, their household). Refused once any account exists.
async fn bootstrap(s: &State, args: &Args) -> Result<(), String> {
    let username = args.flag("username").ok_or("bootstrap needs --username")?.to_string();
    if !crate::accounts::valid_username(&username) {
        return Err("username: 1-64 lowercase letters, digits, '-' or '_'".into());
    }
    let pubkey = match args.flag("npub") {
        Some(n) => Some(crate::auth::nip98::normalize_pubkey(n).ok_or("--npub is not a valid key")?),
        None => None,
    };
    let pw_hash = if args.has("password-stdin") {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
        let pw = line.trim_end_matches(['\r', '\n']).to_string();
        if !crate::auth::password::acceptable(&pw) {
            return Err("password: 8 to 1024 characters".into());
        }
        Some(tokio::task::spawn_blocking(move || crate::auth::password::hash(&pw)).await.map_err(|e| e.to_string())?)
    } else {
        None
    };
    if pubkey.is_none() && pw_hash.is_none() {
        return Err("bootstrap needs --npub or --password-stdin".into());
    }
    let household = match (args.flag("household"), args.flag("title")) {
        (Some(h), t) => {
            if !crate::accounts::valid_slug(h) {
                return Err("household: lowercase letters, digits and '-'".into());
            }
            Some((h.to_string(), t.unwrap_or(h).to_string()))
        }
        (None, _) => None,
    };
    let now = s.now();
    let display = args.flag("display-name").unwrap_or(&username).to_string();
    s.db
        .write(move |tx| -> Result<(), crate::util::Msg> {
            let n: i64 = tx.query_row("SELECT count(*) FROM users", [], |r| r.get(0)).map_err(|e| e.to_string())?;
            if n > 0 {
                return Err("accounts already exist; invite people from the app".into());
            }
            let uid = crate::util::new_id();
            tx.execute(
                "INSERT INTO users (id, username, display_name, password_hash, role, created_utc) VALUES (?1, ?2, ?3, ?4, 'admin', ?5)",
                params![uid, username, display, pw_hash, now],
            )
            .map_err(|e| e.to_string())?;
            if let Some(pk) = pubkey {
                tx.execute(
                    "INSERT INTO user_nostr_keys (pubkey, user_id, label, added_utc) VALUES (?1, ?2, 'bootstrap', ?3)",
                    params![pk, uid, now],
                )
                .map_err(|e| e.to_string())?;
            }
            if let Some((slug, title)) = household {
                crate::accounts::create_household(tx, &now, &slug, &title, &uid).map_err(|e| e.to_string())?;
            }
            Ok(())
        })
        .await.map_err(|e: crate::util::Msg| e.0)?;
    println!("created the first admin account");
    Ok(())
}
