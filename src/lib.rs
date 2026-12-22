//! `homebrew-server`: the shared server core for the homebrew suite's Rust apps.
//!
//! It implements BACKEND.md (in homebrew-transition) once: the data folder, SQLite store and
//! migrations, accounts and households, sign-in and tokens, the record registry and its generic
//! routes, the change feed, drafts, cards and links, files, stored secrets, outbound requests,
//! jobs, notifications, backups, the command line and MCP. Nothing in it names an app.
//! See `SPEC.md` for the module map and what each one guarantees.

// SQL rows are read as plain tuples next to their query, which is clearer here than a named type
// per query; and a few record helpers take the request's parts one by one on purpose.
#![allow(clippy::type_complexity, clippy::too_many_arguments)]

pub mod accounts;
pub mod auth;
pub mod backup;
pub mod bitcoin;
pub mod cli;
pub mod clock;
pub mod config;
pub mod data;
pub mod db;
pub mod drafts;
pub mod error;
pub mod feed;
pub mod files;
pub mod interop;
pub mod jobs;
pub mod mcp;
pub mod migrations;
pub mod notify;
pub mod outbound;
pub mod records;
pub mod routes;
pub mod secrets;
pub mod server;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod util;
pub mod web;

pub use error::{ApiError, ApiResult};
pub use server::{App, State};
