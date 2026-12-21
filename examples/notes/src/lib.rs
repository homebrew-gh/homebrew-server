//! `notes`: the smallest app on `homebrew-server`. A `note` (title, body, pinned, tags) and its
//! child `item` (a checklist line). It exists so the crate's rules are tested over HTTP against a
//! real app, with a parent cascade and the feed exercised.

use homebrew_server::db::Migration;
use homebrew_server::records::{CardParts, EditPolicy, Field, Kind, Record, RecordHooks, RecordType};
use homebrew_server::auth::Caller;
use homebrew_server::server::State;
use homebrew_server::App;
use rusqlite::Transaction;

pub const MIGRATIONS: &[Migration] = &[Migration {
    id: "notes_0001",
    sql: r#"
CREATE TABLE notes (
  id               TEXT PRIMARY KEY,
  household_id     TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  owner_user_id    TEXT NOT NULL REFERENCES users(id),
  visibility       TEXT NOT NULL CHECK (visibility IN ('private', 'household')),
  version          INTEGER NOT NULL DEFAULT 1,
  change_seq       INTEGER NOT NULL,
  created_utc      TEXT NOT NULL,
  updated_utc      TEXT NOT NULL,
  deleted_utc      TEXT,
  created_by       TEXT NOT NULL,
  updated_by       TEXT NOT NULL,
  external_id      TEXT,
  extensions_json  TEXT NOT NULL DEFAULT '{}',
  creator_user_id  TEXT NOT NULL REFERENCES users(id),
  title            TEXT NOT NULL,
  body             TEXT,
  pinned           INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
  archived         INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1)),
  related_note_id  TEXT,
  tags_json        TEXT NOT NULL DEFAULT '[]'
);
CREATE UNIQUE INDEX idx_notes_external_id ON notes (household_id, creator_user_id, external_id)
  WHERE external_id IS NOT NULL AND deleted_utc IS NULL;
CREATE UNIQUE INDEX idx_notes_change_seq ON notes (change_seq);
CREATE INDEX idx_notes_list ON notes (household_id, deleted_utc, created_utc DESC, id DESC);

CREATE TABLE items (
  id               TEXT PRIMARY KEY,
  household_id     TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  owner_user_id    TEXT NOT NULL REFERENCES users(id),
  visibility       TEXT NOT NULL CHECK (visibility IN ('private', 'household')),
  version          INTEGER NOT NULL DEFAULT 1,
  change_seq       INTEGER NOT NULL,
  created_utc      TEXT NOT NULL,
  updated_utc      TEXT NOT NULL,
  deleted_utc      TEXT,
  created_by       TEXT NOT NULL,
  updated_by       TEXT NOT NULL,
  external_id      TEXT,
  extensions_json  TEXT NOT NULL DEFAULT '{}',
  creator_user_id  TEXT NOT NULL REFERENCES users(id),
  note_id          TEXT NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
  text             TEXT NOT NULL,
  done             INTEGER NOT NULL DEFAULT 0 CHECK (done IN (0, 1)),
  position         INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX idx_items_external_id ON items (household_id, creator_user_id, external_id)
  WHERE external_id IS NOT NULL AND deleted_utc IS NULL;
CREATE UNIQUE INDEX idx_items_change_seq ON items (change_seq);
CREATE INDEX idx_items_note ON items (note_id, position);
"#,
}, Migration {
    id: "notes_0002",
    sql: r#"
ALTER TABLE notes ADD COLUMN remind_utc TEXT;
ALTER TABLE notes ADD COLUMN source_note_id TEXT REFERENCES notes(id);
"#,
}];

struct NoteHooks;

impl RecordHooks for NoteHooks {
    fn card(&self, _tx: &Transaction<'_>, _s: &State, _caller: &Caller, _rt: &RecordType, rec: &Record) -> CardParts {
        let tags = rec.fields.get("tags").and_then(|t| t.as_array()).map(|a| a.len()).unwrap_or(0);
        CardParts {
            title: rec.str("title").unwrap_or("").to_string(),
            summary: rec.str("body").map(|b| b.chars().take(120).collect()),
            icon: Some("note".into()),
            date: Some(rec.created_utc[..10].to_string()),
            figures: vec![("Tags".into(), tags.to_string())],
        }
    }
}

pub fn record_types() -> Vec<RecordType> {
    vec![
        RecordType::new(
            "note",
            "notes",
            "notes",
            vec![
                Field::new("title", Kind::Text(200)).required(),
                Field::new("body", Kind::LongText(20_000)),
                Field::new("pinned", Kind::Bool).default(serde_json::json!(false)),
                Field::new("archived", Kind::Bool).default(serde_json::json!(false)),
                Field::new("related_note_id", Kind::Ref("note")),
                Field::list("tags", "tags_json"),
                Field::new("remind_utc", Kind::Timestamp),
                Field::new("source_note_id", Kind::Ref("note")).masked(),
            ],
        )
        .filters(&["pinned", "source_note_id"])
        .archived("archived")
        .hooks(NoteHooks),
        RecordType::new(
            "item",
            "items",
            "items",
            vec![
                Field::new("note_id", Kind::Ref("note")).required(),
                Field::new("text", Kind::Text(200)).required(),
                Field::new("done", Kind::Bool).default(serde_json::json!(false)),
                Field::new("position", Kind::Int { min: 0, max: 1_000_000 }).default(serde_json::json!(0)),
            ],
        )
        .child_of("note_id", "note")
        .order_by("position", false),
    ]
}

/// The app description. `name` is the ref prefix, cookie names and env prefix (`NOTES_*`).
/// Household records may be edited by any contributor (CypherLog's policy).
pub fn app() -> App {
    app_with(EditPolicy::HouseholdContributors)
}

/// The same app under another edit policy (TimeStamp's `OwnerOnly`).
pub fn app_with(policy: EditPolicy) -> App {
    let mut a = App::new("notes", env!("CARGO_PKG_VERSION"), MIGRATIONS);
    a.records = record_types();
    a.edit_policy = policy;
    a
}
