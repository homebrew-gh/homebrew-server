//! The crate's own migrations (`hs_…`). They run before an app's (`app_…`). Forward only: a
//! released migration is never edited, a fix is a new one.
//!
//! Ported from TimeStamp's SCHEMA.md §4 with `archive` renamed `household` and the entry-specific
//! tables made generic over record types.

use crate::db::Migration;

pub const CRATE: &[Migration] = &[Migration { id: "hs_0001", sql: HS_0001 }];

const HS_0001: &str = r#"
CREATE TABLE server_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE CHECK (length(username) BETWEEN 1 AND 64),
  display_name TEXT NOT NULL,
  email TEXT CHECK (email IS NULL OR (email = lower(email) AND email LIKE '%_@_%')),
  email_verified_utc TEXT,
  pending_email TEXT,
  email_reset_allowed INTEGER NOT NULL DEFAULT 1 CHECK (email_reset_allowed IN (0, 1)),
  password_hash TEXT,
  backup_age_recipient TEXT CHECK (backup_age_recipient IS NULL OR backup_age_recipient GLOB 'age1*'),
  backup_key_confirmed_utc TEXT,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'unclaimed', 'disabled')),
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
  created_utc TEXT NOT NULL,
  CHECK (backup_age_recipient IS NULL OR backup_key_confirmed_utc IS NOT NULL)
);
CREATE UNIQUE INDEX idx_users_verified_email ON users (email)
  WHERE email IS NOT NULL AND email_verified_utc IS NOT NULL;

CREATE TABLE user_nostr_keys (
  pubkey TEXT PRIMARY KEY CHECK (length(pubkey) = 64 AND pubkey NOT GLOB '*[^0-9a-f]*'),
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  added_utc TEXT NOT NULL,
  last_used_utc TEXT
);
CREATE INDEX idx_user_nostr_keys_user ON user_nostr_keys (user_id);

CREATE TRIGGER trg_keep_one_signin_key BEFORE DELETE ON user_nostr_keys
WHEN (SELECT status FROM users WHERE id = OLD.user_id) = 'active'
 AND (SELECT password_hash FROM users WHERE id = OLD.user_id) IS NULL
 AND (SELECT count(*) FROM user_nostr_keys WHERE user_id = OLD.user_id) = 1
BEGIN
  SELECT RAISE(ABORT, 'an active account needs a password or at least one Nostr key');
END;

CREATE TRIGGER trg_keep_one_signin_user BEFORE UPDATE OF password_hash, status ON users
WHEN NEW.password_hash IS NULL AND NEW.status = 'active'
 AND NOT EXISTS (SELECT 1 FROM user_nostr_keys WHERE user_id = NEW.id)
BEGIN
  SELECT RAISE(ABORT, 'an active account needs a password or at least one Nostr key');
END;

CREATE TABLE households (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE CHECK (slug GLOB '[a-z0-9]*' AND slug NOT GLOB '*[^a-z0-9-]*' AND length(slug) BETWEEN 1 AND 64),
  title TEXT NOT NULL,
  timezone TEXT,
  created_utc TEXT NOT NULL
);

CREATE TABLE household_members (
  household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'contributor' CHECK (role IN ('owner', 'contributor', 'reader')),
  joined_utc TEXT NOT NULL,
  PRIMARY KEY (household_id, user_id)
);
CREATE INDEX idx_household_members_user ON household_members (user_id);

CREATE TABLE invitations (
  id TEXT PRIMARY KEY,
  household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'contributor' CHECK (role IN ('owner', 'contributor', 'reader')),
  email TEXT CHECK (email IS NULL OR email = lower(email)),
  token_hash TEXT UNIQUE,
  nostr_pubkey TEXT CHECK (nostr_pubkey IS NULL OR (length(nostr_pubkey) = 64 AND nostr_pubkey NOT GLOB '*[^0-9a-f]*')),
  invited_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  expires_utc TEXT NOT NULL,
  accepted_utc TEXT,
  accepted_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_utc TEXT NOT NULL,
  CHECK (token_hash IS NOT NULL OR nostr_pubkey IS NOT NULL)
);

CREATE TABLE auth_challenges (
  challenge TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('sign_in', 'add_key', 'signup', 'step_up', 'password_reset', 'email_verify')),
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  pubkey TEXT CHECK (pubkey IS NULL OR (length(pubkey) = 64 AND pubkey NOT GLOB '*[^0-9a-f]*')),
  invitation_id TEXT REFERENCES invitations(id) ON DELETE CASCADE,
  expires_utc TEXT NOT NULL,
  used_utc TEXT,
  CHECK (purpose NOT IN ('add_key', 'step_up', 'password_reset', 'email_verify') OR user_id IS NOT NULL),
  CHECK (purpose <> 'signup' OR (pubkey IS NOT NULL AND invitation_id IS NOT NULL))
);

CREATE TABLE trusted_devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  window_start_utc TEXT,
  created_utc TEXT NOT NULL,
  last_used_utc TEXT NOT NULL,
  expires_utc TEXT NOT NULL
);
CREATE INDEX idx_trusted_devices_user ON trusted_devices (user_id, last_used_utc);

-- Tokens: hashes only. Scopes: read, draft, write, backlink. Household and visibility limits are
-- JSON arrays; '["*"]' means every household the person belongs to.
CREATE TABLE auth_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('session', 'device', 'api', 'mcp', 'peer_app')),
  label TEXT NOT NULL,
  household_ids_json TEXT NOT NULL DEFAULT '["*"]',
  allowed_visibilities_json TEXT NOT NULL DEFAULT '["private","household"]',
  scopes_json TEXT NOT NULL DEFAULT '["read"]',
  signed_in_with_pubkey TEXT,
  signed_in_with_password INTEGER NOT NULL DEFAULT 0 CHECK (signed_in_with_password IN (0, 1)),
  trusted_device_id TEXT REFERENCES trusted_devices(id) ON DELETE SET NULL,
  created_by_token_id TEXT REFERENCES auth_tokens(id) ON DELETE CASCADE,
  expires_utc TEXT,
  last_used_utc TEXT,
  created_utc TEXT NOT NULL,
  CHECK (kind NOT IN ('mcp', 'peer_app') OR scopes_json NOT LIKE '%"write"%')
);
CREATE INDEX idx_auth_tokens_user ON auth_tokens (user_id, kind);
CREATE INDEX idx_auth_tokens_pubkey ON auth_tokens (signed_in_with_pubkey) WHERE signed_in_with_pubkey IS NOT NULL;

CREATE TABLE device_pairings (
  user_code TEXT PRIMARY KEY,
  device_code_hash TEXT NOT NULL UNIQUE,
  interval_sec INTEGER NOT NULL DEFAULT 5,
  device_name TEXT NOT NULL,
  client_kind TEXT NOT NULL CHECK (client_kind IN ('appletv', 'roku', 'mobile', 'desktop')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'claimed', 'expired')),
  approved_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  approved_scopes_json TEXT,
  approved_household_ids_json TEXT,
  issued_token_id TEXT REFERENCES auth_tokens(id) ON DELETE SET NULL,
  failed_polls INTEGER NOT NULL DEFAULT 0,
  last_poll_utc TEXT,
  expires_utc TEXT NOT NULL,
  created_utc TEXT NOT NULL
);

-- Removals (B §7): who could see a record learns they no longer can. No FK to the record.
CREATE TABLE record_removals (
  change_seq INTEGER PRIMARY KEY,
  record_type TEXT NOT NULL,
  record_id TEXT NOT NULL,
  household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  was_visibility TEXT NOT NULL CHECK (was_visibility IN ('private', 'household')),
  reason TEXT NOT NULL CHECK (reason IN ('hard_delete', 'narrowed')),
  removed_utc TEXT NOT NULL
);
CREATE INDEX idx_record_removals_household ON record_removals (household_id, change_seq);

CREATE TABLE drafts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  record_type TEXT NOT NULL,
  target_id TEXT,
  base_version INTEGER,
  content_json TEXT NOT NULL,
  drafted_by TEXT CHECK (drafted_by IS NULL OR drafted_by GLOB 'agent:?*' OR drafted_by GLOB 'importer:?*'),
  drafted_by_token_id TEXT REFERENCES auth_tokens(id) ON DELETE SET NULL,
  note TEXT,
  created_utc TEXT NOT NULL,
  updated_utc TEXT NOT NULL,
  CHECK (record_type <> 'link' OR target_id IS NULL),
  CHECK (record_type = 'link' OR (target_id IS NULL) = (base_version IS NULL))
);
CREATE INDEX idx_drafts_user ON drafts (user_id, household_id, updated_utc);
CREATE UNIQUE INDEX idx_drafts_self_edit ON drafts (user_id, record_type, target_id)
  WHERE target_id IS NOT NULL AND drafted_by IS NULL;

-- Who proposed what an approved draft wrote (B §4 provenance: the record says the person).
CREATE TABLE approvals (
  id TEXT PRIMARY KEY,
  household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  record_type TEXT NOT NULL,
  record_id TEXT NOT NULL,
  drafted_by TEXT NOT NULL,
  note TEXT,
  approved_by TEXT NOT NULL,
  approved_utc TEXT NOT NULL
);
CREATE INDEX idx_approvals_record ON approvals (record_id);

-- Links from this app's records (from_type, from_id) to any ref.
CREATE TABLE record_links (
  id TEXT PRIMARY KEY,
  household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  from_type TEXT NOT NULL,
  from_id TEXT NOT NULL,
  to_ref TEXT NOT NULL CHECK (to_ref GLOB '?*:?*:?*'),
  relation TEXT NOT NULL DEFAULT 'related',
  created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_utc TEXT NOT NULL,
  change_seq INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_record_links_unique ON record_links (from_type, from_id, to_ref, relation);
CREATE INDEX idx_record_links_to ON record_links (to_ref);
CREATE INDEX idx_record_links_from ON record_links (from_id);

CREATE TABLE record_backlinks (
  to_ref TEXT NOT NULL CHECK (to_ref GLOB '?*:?*:?*'),
  from_ref TEXT NOT NULL CHECK (from_ref GLOB '?*:?*:?*'),
  relation TEXT NOT NULL DEFAULT 'related',
  received_from_token_id TEXT REFERENCES auth_tokens(id) ON DELETE SET NULL,
  received_utc TEXT NOT NULL,
  PRIMARY KEY (to_ref, from_ref, relation)
);

CREATE TABLE jobs (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  dedupe_key TEXT,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  run_after_utc TEXT NOT NULL,
  leased_by TEXT,
  lease_expires_utc TEXT,
  last_error TEXT,
  result_json TEXT,
  created_utc TEXT NOT NULL,
  finished_utc TEXT
);
CREATE INDEX idx_jobs_queue ON jobs (status, run_after_utc);
CREATE UNIQUE INDEX idx_jobs_dedupe ON jobs (dedupe_key) WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running');

CREATE TABLE credentials (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  household_id TEXT REFERENCES households(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  secret_encrypted BLOB NOT NULL,
  needs_reentry INTEGER NOT NULL DEFAULT 0 CHECK (needs_reentry IN (0, 1)),
  created_utc TEXT NOT NULL,
  last_used_utc TEXT
);

CREATE TABLE notification_channels (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('email', 'nostr_dm', 'shoutrrr', 'webhook')),
  label TEXT NOT NULL,
  config_encrypted BLOB NOT NULL,
  events_json TEXT NOT NULL DEFAULT '["backup_failure"]',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  verified_utc TEXT,
  needs_reentry INTEGER NOT NULL DEFAULT 0 CHECK (needs_reentry IN (0, 1)),
  last_success_utc TEXT,
  last_error TEXT,
  created_utc TEXT NOT NULL
);
CREATE INDEX idx_notification_channels_user ON notification_channels (user_id) WHERE enabled = 1;

-- One row per notification sent, so an event is never sent twice (dedupe_key is the app's).
CREATE TABLE notifications_sent (
  dedupe_key TEXT NOT NULL,
  channel_id TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
  sent_utc TEXT NOT NULL,
  PRIMARY KEY (dedupe_key, channel_id)
);

-- Content-addressed files (B §11). Each row is one blob on disk; references are counted from
-- the app's tables that name it.
CREATE TABLE files (
  sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
  bytes INTEGER NOT NULL,
  detected_type TEXT NOT NULL,
  created_utc TEXT NOT NULL
);

-- Who uploaded a file into which household, so only they can attach it until a record names it.
CREATE TABLE file_uploads (
  sha256 TEXT NOT NULL REFERENCES files(sha256) ON DELETE CASCADE,
  household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  uploaded_utc TEXT NOT NULL,
  PRIMARY KEY (sha256, household_id, user_id)
);

-- Email sends per address per hour (resets, verifications, channel tests together).
CREATE TABLE email_sends (
  address_hash TEXT NOT NULL,
  sent_utc TEXT NOT NULL
);
CREATE INDEX idx_email_sends ON email_sends (address_hash, sent_utc);

CREATE TABLE user_preferences (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
  prefs_json TEXT NOT NULL DEFAULT '{}',
  version INTEGER NOT NULL DEFAULT 1,
  updated_utc TEXT NOT NULL,
  PRIMARY KEY (user_id, household_id)
);
"#;
