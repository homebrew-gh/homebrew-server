//! MILESTONES M1: nothing app-specific in the shared crate. This fails the build if the crate's
//! source names an app of the suite, one of their record types as a type or ref, or one of their
//! routes. (The example app in `examples/` is outside the crate and isn't checked.)

use std::path::Path;

/// Banned anywhere, any case.
const APPS: &[&str] = &["cypherlog", "fiatlife", "nomoxcel", "timestamp-app", "erv-app"];

/// App record types (CypherLog's SCHEMA §2), banned as a quoted name or in a ref.
const TYPES: &[&str] = &[
    "property", "room", "feature", "item", "vehicle", "company", "work_log", "maintenance", "completion", "warranty", "pet",
    "vet_visit", "project", "project_entry", "task", "material", "research_note", "subscription", "bill", "budget", "entry",
];

/// App route segments and app job or event names.
const ROUTES: &[&str] = &[
    "/properties", "/rooms", "/features", "/items", "/vehicles", "/companies", "/work-logs", "/maintenance", "/completions",
    "/warranties", "/pets", "/vet-visits", "/projects", "/project-entries", "/tasks", "/materials", "/research-notes", "/history",
    "/subscriptions", "/bills", "/budgets", "/entries", "due_scan", "maintenance_due", "warranty_expiring",
];

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs" || x == "sql") {
            out.push((p.display().to_string(), std::fs::read_to_string(&p).unwrap()));
        }
    }
}

#[test]
fn crate_source_names_no_app() {
    let mut files = vec![];
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    assert!(files.len() >= 20, "found only {} source files", files.len());
    let mut hits = vec![];
    for (path, text) in &files {
        let lower = text.to_ascii_lowercase();
        for (n, line) in lower.lines().enumerate() {
            for a in APPS {
                if line.contains(a) {
                    hits.push(format!("{path}:{}: names the app {a}", n + 1));
                }
            }
            for t in TYPES {
                for form in [format!("\"{t}\""), format!("'{t}'")] {
                    if line.contains(&form) {
                        hits.push(format!("{path}:{}: names the record type {form}", n + 1));
                    }
                }
                // In a ref (`app:type:id`), not a Rust path (`tokio::task::`).
                let r = format!(":{t}:");
                if line.match_indices(&r).any(|(i, _)| !line[..i].ends_with(':') && !line[i + r.len()..].starts_with(':')) {
                    hits.push(format!("{path}:{}: names the record type in a ref {r}", n + 1));
                }
            }
            for r in ROUTES {
                let bounded = line.match_indices(r).any(|(i, _)| {
                    let next = line[i + r.len()..].chars().next();
                    !matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '-')
                });
                if bounded {
                    hits.push(format!("{path}:{}: names the app route {r}", n + 1));
                }
            }
        }
    }
    assert!(hits.is_empty(), "the shared crate names app-specific things:\n{}", hits.join("\n"));
}

/// The ban list catches what it is meant to (so a typo in it can't make the test pass vacuously).
#[test]
fn the_ban_list_bites() {
    let probe = "let r = format!(\"cypherlog:vehicle:{id}\"); t.add(Method::GET, \"/households/{slug}/vehicles\", h);";
    let lower = probe.to_ascii_lowercase();
    assert!(APPS.iter().any(|a| lower.contains(a)));
    assert!(lower.contains(":vehicle:"));
    assert!(ROUTES.iter().any(|r| lower.contains(r)));
}
