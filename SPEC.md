# homebrew-server: the shared crate for the suite's Rust servers

Status: **draft for review, 19 Dec 2026.** No code yet. Working name from
`homebrew-transition/BACKEND.md` §17.

## 1. What it is

One Rust library crate holding what every Rust server in the homebrew suite has inside
(BACKEND.md §3–§16), so CypherLog, NoMoXcel, FiatLife and ERV share one copy of the
security-critical code instead of four. It is a port of TimeStamp's rules (TimeStamp `SCHEMA.md`
§8, §10, §12 and `INVARIANTS.md`), with their tests.

**The rule for what goes in:** a part goes in the crate only if every one of the four apps needs it
unchanged. Each app keeps its own record tables, routes, cards, MCP tools, job kinds, importer
mapping and integrations (SimpleFIN, AI). Nothing names an app: a build test fails if
the source mentions `cypherlog`, `fiatlife`, `nomoxcel` or `erv`, or any app's record type.

**Normative sources, in order:** BACKEND.md (must build as written; changes proposed in
homebrew-transition first), then TimeStamp's `SCHEMA.md` and `INVARIANTS.md` for the detail
BACKEND points at ("TS §"). Where this file and those disagree, they win and this file is fixed.

CypherLog starts the crate (PLAN step 3); the others build on it in PLAN step 5.

## 2. Stack

Matching the three existing Rust servers, so they can adopt it without a rewrite:

| Need | Choice |
|---|---|
| HTTP | `axum` 0.7, `tokio`, `tower`, `tower-http` 0.5 |
| Database | `rusqlite` (bundled SQLite, FTS5), WAL; one writer connection behind a mutex that serializes write transactions, plus a small pool of read connections |
| Passwords | `argon2` 0.5 (argon2id) |
| Stored secrets | `chacha20poly1305` (XChaCha20-Poly1305), `hkdf`, `sha2` |
| Feed cursors | `aes-gcm` |
| Nostr | `nostr` 0.44 (event and signature checks, NIP-98, NIP-44 and NIP-59 for NIP-17 DMs); no relay client except for sending DMs |
| Outbound HTTP | `reqwest` 0.12 (rustls) with a custom DNS resolver and connector that check the IP after resolution (§3.9) |
| Email | `lettre` (SMTP) |
| IDs | `uuid` v7 |
| Logs | `tracing` |

MIT licence, like the apps. Local repo for now (`~/Projects/homebrew-server`, `main`); apps depend
on it by path until it has a remote.

## 3. Modules

Each module names the BACKEND section it builds and the TimeStamp text it ports.

### 3.1 `data` — data folder, lock, configuration (B §3)
- Resolves `<data>` once at startup; refuses a path that doesn't exist; checks `files/`,
  `staging/`, `backups/` and `secrets/` are on one filesystem.
- `<app>.lock`: one process per data folder, for `serve` and every CLI command.
- Crash-safe file writes: temporary name, `fsync`, rename, `fsync` of the folder.
- `Config` with the app's prefix (`<APP>_DATA`, `_LISTEN`, `_PUBLIC_URL`, `_ALSO_URLS`, `_TRUSTED_PROXIES`,
  `_SMTP_*`, `_OUTBOUND_ALLOW`, `_NOSTR_RELAY`, `_NOSTR_RELAY_ADDRESSES`, `_PEER_<NAME>_URL`, `_TIMEZONE`), from flags and environment.

### 3.2 `db` — store and migrations (B §2, §14)
- Opens `app.db` in WAL with foreign keys on; `with_write(|tx| …)` and `with_read(|conn| …)`.
- Migrations: the crate's own numbered list (`hs_0001…`) and the app's (`app_0001…`), each run in
  its own transaction or written to be safe to re-run, recorded in `schema_migrations`. A copy of
  the database is taken first (`<app>-pre-<version>.db`). Refuses to start on a database newer than
  the binary.
- `server_meta` (`change_seq`, `sync_epoch`, `removals_pruned_seq`, plus app keys).

### 3.3 `records` — the common columns and the record registry (B §4)
- The B §4 column set as a SQL fragment and a Rust struct (`RecordMeta`).
- `RecordType`, a trait each app implements per table: table name, ref type, route plural, parent
  (if any), validation, how to read and write its own fields, card builder, search text. The crate
  drives the common behaviour from it: UUIDv7 IDs, `version` and `expected_version` (`409`),
  `change_seq` on every write, soft and hard delete with removals, `external_id` rules (TS §8
  mechanism 4), unknown fields kept in `extensions_json`, visibility (`private`, `household`), and
  ref parsing (300 bytes, no whitespace or controls, three parts).
- A generic router for B §6's five routes per type, with paging (1–200, opaque cursors), so an
  app's list, create, read, edit and delete routes behave the same way in every app. Apps add
  filters and their own routes.
- Hooks an app can use for rules BACKEND leaves to it: who may edit a `household` record, children
  that follow a parent, and checks on references between records.

### 3.4 `accounts` — people, households, invitations (B §5; TS §8 "Signing in", mechanism 4)
- Tables `users`, `user_nostr_keys` (with the "keep one way in" triggers), `households`,
  `household_members` (`owner`, `contributor`, `reader`), `invitations`, `auth_challenges`,
  `user_preferences`.
- Invitation only; `bootstrap` creates the first admin and household from the console; accepting
  while signed in mints nothing; accepting into a household you're already in is `409`.

### 3.5 `auth` — sign-in, tokens, devices, limiter, step-up (B §5; TS §8 mechanisms 1–3, §10.7)
- Nostr sign-in by challenge (NIP-98 kind 27235, 60-second window, single use, `u` equal to one of
  the server's URLs); per-request NIP-98 with body hash and a 120-second replay memory that
  also rejects events signed before the server started.
- Password sign-in (argon2id) through **one limiter**: per address (IPv4 /32, IPv6 /64), per
  account, per trusted device; reserved atomically before argon2; failure buckets never evicted
  early; a full request-rate map refuses rather than evicts; the client address from trusted proxies
  only.
- Trusted devices (32 random bytes, only the hash stored, 180 days, 10 per person, never
  authenticate alone).
- Step-up: `current_password` or a NIP-98 step-up bound to URL, method, body hash and a single-use
  `step_up` challenge, signed by a key the account already had; one identical `403` on failure.
- Removing a credential revokes its sessions and tokens and every other trusted device.
- `auth_tokens` (`session`, `device`, `api`, `mcp`, `peer_app`): hashes only, shown once, limited to
  listed households and visibilities, never broader than the maker; `mcp` and `peer_app` can never
  hold `write` (a CHECK).
- Device pairing (RFC 8628).
- Cookie writes need matching `Origin` and `application/json`; logout works with a dead cookie.
- Password reset and email verification: always `202`, at most 3 emails per address per hour, a
  used reset revokes everything.

### 3.6 `routes` — classification and errors (B §6)
- Every route is registered with a class (none, session only, token with scope X, admin session)
  in one table; middleware enforces it; `route_table()` lets the sweep test check every registered
  route is classified.
- Errors: the fixed bodies in B §6's table, never echoing identifiers, content or Rust type names
  (a JSON body that doesn't parse is `invalid request body`).
- `GET /api/v1/health`.
- `openapi` helpers: a test that fails when `docs/openapi.json` and the registered routes drift.

### 3.7 `feed` — the change feed (B §7; TS §12.2)
- `next_change_seq(tx)`; `record_removals` (`narrowed`, `hard_delete`, `was_visibility`) with a
  number after the record's; `GET /households/{slug}/changes` merging every registered type's
  changed rows with removals in one ordered stream, `pos`, `limit` 1–1000, `start=now`, the
  listing floor.
- Cursors sealed with AES-256-GCM under a key from `sync_epoch`, bound to household, person and the
  token's visibilities; `410 {"error":"resync"}` for one that won't open, belongs to someone else,
  points past the current number, or is older than pruned removals. A restore sets a new epoch.

### 3.8 `secrets` — stored secrets (B §9; TS §10.1)
- `secrets/server.key`, HKDF labels `"<app>:secrets:v1:aead"` and `"<app>:secrets:v1:kid"`,
  XChaCha20-Poly1305, blob `0x01 ‖ kid ‖ nonce ‖ ct`, associated data binding table, row and owning
  columns. `needs_reentry` instead of failing. Offline rotation with crash recovery that runs before
  any key is generated.
- `credentials` table and `/admin/credentials` routes. `set_server_credential` keeps one server-wide
  secret of a kind, for an app whose own admin settings hold it.

### 3.9 `outbound` — every request the server makes (B §12; TS §10.4)
- One client: `http`/`https` only, no environment proxy, the IP checked after DNS against TS
  §10.4's list, at most 5 redirects each checked, credential headers dropped on a host change,
  connect/TLS/header/whole-request timeouts, body caps.
- Two flavours: user-supplied URLs (never local) and admin integrations (local only for hosts in
  `<APP>_OUTBOUND_ALLOW`).
- `post_json_admin_stream` reads an admin integration's answer as it arrives, for answers that take
  minutes: the same address and redirect checks, with the caller's limits on silence, total time and
  size. Dropping the answer hangs up.
- Fixed error texts to people; remote detail to the log.

### 3.10 `jobs` — the queue and scheduler (B §12; TS §10.2, §10.9)
- `jobs` table; claim in one short transaction; 2-minute lease renewed every 40 s; a lost lease
  cancels the handler; fenced commit (`WHERE id = ? AND status = 'running' AND leased_by = ?`) in the
  same transaction as the result; back-off `min(30s · 2^(attempts−1), 1h)`; unknown kind fails at
  once; `dedupe_key` with `ON CONFLICT DO NOTHING`; payloads never hold secrets.
- Apps register handlers by kind. The crate has `notify`, `backup_db`, `cleanup`.
- A scheduler (startup, then every minute, in the home time zone) that apps give daily or periodic
  producers to.

### 3.11 `drafts` — drafts and approval (B §8; TS §12.1, §12.4 proposals)
- `drafts` table and routes; unknown `record_type` refused at creation; a token sees only its own;
  Approve needs `write` and a non-reader and calls the registered type's create, edit or link with
  every check; a failed check keeps the draft.

### 3.12 `interop` — cards, links, backlinks, peer cards (B §6; TS §12.4, §8 Interop)
- `GET /cards/{ref}`, `POST /cards` (1–100 refs), built by each type's card builder, hidden equals
  missing, batches leave hidden and missing out alike.
- `record_links` and `GET /links?ref=` (`links`, `linked_from`), with the audience rule as a hook
  the app's types supply.
- `POST /backlinks` (always `202`, 60 a minute per token), `record_backlinks`, `GET /peer-cards`
  through the outbound client with stored `peer_app` credentials.
- `interop::ask_peer(state, user, app, path)`: a `GET` on another app with the key that person gave
  for it, never another's, within 4 seconds. The answer, or `NotConnected`, `Refused` or
  `Unavailable`. `GET /me/peer-tokens` also lists `peers`, the apps this server can reach.
- The `peer` scope (`Scope::Peer`), for `peer_app` tokens only. A route marked with it is one an app
  keeps for the suite's other apps, and a token holding only `peer` opens nothing else. People and
  agents never hold it (`examples/notes/tests/peers.rs`).
- Card format: TimeStamp's, with `household` for `archive` until contract v0 decides.

### 3.13 `files` — content-addressed files (B §11; TS §10.6)
- `files/ab/cd/<sha256>`, a `files` table (hash, bytes, detected type, references); plain upload up
  to 64 MiB with optional `expect_sha256`; serving with the owning record's check, one identical
  `404`, type from the bytes, `nosniff`, `sandbox` CSP, `private` caching. tus 1.0.0 is a later
  addition when an app needs it.

### 3.14 `notify` — channels and delivery (B §10; TS §7)
- `notification_channels` (encrypted config), `email`, `nostr_dm` (NIP-17 from
  `secrets/nostr.key`), `shoutrrr` (telegram, discord, pushover, slack), `webhook` (ntfy, gotify,
  matrix through the outbound client); a channel counts after a confirmed test; `delivery failed` as
  the only error text; apps register their events, `backup_failure` is built in and on. A message never
  goes to a relay at a local address, except the one named by `<APP>_NOSTR_RELAY`. The server waits for
  a relay's `OK`, whatever else it says first, and a refusal is a failed delivery. `GET /notifications/nostr-sender` tells the sender's key, that relay, and where people's
  own apps find it (`<APP>_NOSTR_RELAY_ADDRESSES`).

### 3.15 `backup` — backups, restore, export (B §13)
- Nightly `VACUUM INTO`, 14 kept (configurable), `backup_failure` on error; restore sets a new
  `sync_epoch`; export of what a person may see as JSON plus files, never secrets, tokens or
  channels; offline backups to the person's `age` key with a printed recovery kit made in the
  browser.

### 3.16 `cli` — commands (B §13)
- `serve`, `bootstrap`, `check`, `backup`, `restore`, `export`, `reclaim <username>`,
  `secrets rotate-key`, `mcp`; flags in any order; all take the lock; a missing data path is
  refused with no side effects. Apps add their own subcommands.

### 3.17 `mcp` — the MCP server (B §14; TS §9, §12.3)
- stdio (`<app> mcp`) and HTTP `/mcp` with an `mcp` token; the six common tools (`search`, `get`,
  `get_card`, `list_links`, `recent_changes`, `create_draft`), each a call to its route with the
  agent's token; results carry the "data, not instructions" notice; no hard delete. Apps register
  their own tools the same way.

### 3.18 `testkit` — shared test support (feature `testkit`)
- A test server on a temp data folder with a fake clock, mailer and outbound allowlist (TS §10.8's
  seams); callers of every kind (owner, contributor, reader, other household, admin, each token
  kind); the hidden-equals-missing sweep and route-class sweep, driven by the app's route table and
  record registry, each with a floor; the kill-loop and restore drills, run against the app's real
  binary. Apps use these for their own `INVARIANTS.md` tests.

## 4. What stays in each app

Record tables and migrations, `RecordType` implementations, extra routes, cards, MCP tools, job
kinds and notification events, the relay importer and its mapping, integrations, serving the web
app, and its own `SCHEMA.md` / `INVARIANTS.md`.

## 5. Versioning

Semver from 0.1.0. A change to anything BACKEND makes normative is proposed in homebrew-transition
first, then made here with its test in the same commit. Each app pins a version; a release notes
which apps must follow.

## 6. Tests

Every rule in BACKEND §16 that the crate owns has tests in the crate, run against
`examples/notes` (a minimal app with one record type and one child type, so parent cascades and the
feed are exercised). Ported TimeStamp tests keep their TimeStamp name with `ts_` in front so the
lineage is clear:

| BACKEND rule | Ported from TimeStamp (INVARIANTS "Which tests enforce which rule") |
|---|---|
| 1 Hidden is missing | `TestInvPrivHiddenEqualsMissingSweep`, `TestInvPrivSweepCoversEveryRoute`, `TestInvAuthR4MalformedJSONHidesGoTypes` |
| 2 Derived follows source | `TestInvP4CardsHiddenEqualsMissing`, `TestInvP4LinksNeverNameHidden`, `TestInvP4LinkAudienceRule`, `TestInvP4ChangesRevealNothingHidden` |
| 3 Import IDs | `TestInvPrivExternalIDNoCrossOwnerLeakOrOracle`, `TestInvPrivR4NarrowingNeverCollidesOnImportIDs`, `TestInvPrivR4ImporterRetryAfterNarrowing` |
| 4 Unknown fields | `TestInvStoreUnknownFieldsSurviveRewrites` (as database rows) |
| 5 Validate first | `TestInvPrivInvalidInputRejectedWithoutDiskChanges`, failure injection on every write path |
| 6 Tokens can't become people | `TestInvAuthInvitationAcceptNeverTurnsTokensIntoSessions`, `TestInvAuthTokenMintingRules`, `TestInvP3MCPOnlyAcceptsMCPKeys`, `TestInvP4ProposalsChangeNothingUntilApproved` |
| 7 Routes classified | `TestInvAuthRouteTableCoversEveryRegisteredRoute`, `TestInvAuthRouteClassSweep` |
| 8 Step-up, removal | `TestInvAuthCredentialChangesRequireStepUp`, `TestInvAuthR4StepUpProofBinding`, `TestInvAuthKeyRemovalEndsItsSessionsAndMintedTokens`, `TestInvAuthPasswordChangeRevokesOthersKeepsCurrent`, `TestInvAuthR4DeviceRevocation` |
| 9 Own URL | `TestInvAuthNIP98SignInURLBinding`, `TestInvAuthNIP98RequestAuth` |
| 10 Limiter | every test in TS INVARIANTS rule 17, the drills included |
| 11 Cookie writes | `TestInvAuthCookieWritesRequireOriginAndJSON`, `TestInvAuthLoginAndSignInRejectCrossSite`, `TestInvAuthLogoutAndExpiry` |
| 12 Secrets | `TestInvP2SecCredentialsEncryptedAndBoundToRow`, `TestInvP2SecMissingServerKeyFailsClosedNotDown`, `TestInvP2SecRotationCrashRecovery`, `TestInvP2SecCLIRotateKey`, `TestInvP2SecExportNeverCarriesSecrets` |
| 13 Jobs | `TestInvP2JobLeaseFencing`, `TestInvP2JobRequeueSweep`, `TestInvJobFailedCommitLeavesNothing` (rule 5 too) |
| 14 Outbound | `TestInvP2OutIPAllowedTable`, `TestInvP2OutNoEnvProxy`, `TestInvP2OutUserClientBlocksLoopback`, `TestInvP2OutAdminClientAllowlist`, `TestInvP2OutRedirects`, `TestInvP2OutChannelSchemes`, `TestInvP2OutChannelErrorsDontEcho` |
| 15 Email | `TestInvP2MailResetAlwaysSame202AndCapsSends`, `TestInvP2MailResetConfirmRevokesEverything` |
| 16 Migrations | a crash between applying and recording each migration, then a clean start |
| 17 Restore | `TestDrillRestore` |
| 18 Kill -9 | `TestDrillSIGKILLLoop` (≥ 200 kills, integrity check and counts after each restart) |
| 19 Floors | in every sweep and drill |
| Feed | `TestInvP4SyncCopyMatchesTheList`, `TestInvP4ChangesCursors`, `TestInvP4ChangesStartNow` |

TimeStamp tests about plain folders, reindex, media, transcription, world days and legacy release
are not ported: those are TimeStamp's own (B §2, second column).

Slow drills sit behind the `drills` feature: `cargo test --features drills -- --test-threads=1`.

## 7. Where the build differs from this spec (M1)

Written when M1 was built. Each line is what was built, and why. None changes a BACKEND rule; the
ones marked **(B)** go further than BACKEND says and should be proposed in homebrew-transition if
the other apps are to follow.

- **Tables.** Besides §3's, the crate has `file_uploads` (an upload is usable only by its uploader
  until a record names it; unclaimed uploads go after 24 hours) and `approvals` (who approved which
  draft). `App.file_refs` names the columns that hold file hashes, so `files` can count references.
- **Tokens.** The token field is `allowed_visibilities` (not `visibilities`), matching the cursor
  binding in §3.7. `auth_tokens.created_by_token_id` records which session minted a token, so a
  credential's removal can end what it started.
- **Removing a credential** (B §5): removing a Nostr key ends that key's sessions, the tokens they
  minted, and every trusted device except the caller's; other sessions stay. Adding a key revokes
  nothing. A password or email change, and a used reset, revoke **every** session and token but the
  caller's own (TimeStamp's behaviour), which is broader than "what it started". **(B)**
- **A corrupt or unreadable `server.key`** fails closed (stored secrets read as `needs_reentry`,
  nothing new can be stored) and the server keeps serving, the same as a missing key. **(B)**
- **Outbound.** The blocked list adds `100::/64` (discard) and `3fff::/20` (documentation) to TS
  §10.4's. "At most 5 redirects" means the sixth is refused.
- **Several addresses.** `_PUBLIC_URL` is the primary URL, used to build links;
  `_ALSO_URLS` (comma-separated) lists the other addresses the same server answers at. A cookie
  write's `Origin` may be any of their origins, and a NIP-98 `u` may be any of them followed by the
  path and query. **(B)**
- **Cookie writes.** A request that carries an `Authorization` header is judged by that header, not
  by cookie-write rules, even on a public route (an invitation accepted with NIP-98 has no cookie).
- **Backups.** `backup` from the CLI always makes a new `<app>-manual-<UTC time>.db`; only the nightly
  job reuses an existing copy for its date. `restore` checkpoints the current database's WAL before
  keeping it as `<app>-before-restore-<time>.db`, so the kept copy is complete after a crash.
- **Migrations.** The testkit feature has `db::FAIL_AFTER_APPLY`, a crash point after a migration is
  applied and before it is recorded, used by the rule 16 test.
- **MCP over stdio** takes its token from `<APP>_MCP_TOKEN`; it is never a flag (flags show in
  `ps`).
- **Server internals.** The router is held as `Mutex<Option<Router>>` on the state so a stopped test
  server releases it (state → router → state would otherwise never drop).
- **Testkit.** Beyond §3.18: `restart`, `stop`/`start` on a kept data folder, `login`/`login_from`,
  `sign_in`, `nip98_with`, `send_with`/`send_public`, `works(secret)` and `enqueue`.
- **Lints.** `cargo clippy -D warnings` is clean with `type_complexity` and `too_many_arguments`
  allowed crate-wide (SQL rows read as tuples beside their query). NIP-98 checks fail with a unit
  `Rejected` error that carries no detail.
- **Name ban.** `tests/no_app_names.rs` fails the build if `src/` names a suite app, an app record
  type as a quoted name or in a ref, or an app route.
- **Not built in M1** (an app needs them first): tus uploads, offline `age`-encrypted backups and
  the printed recovery kit (the `backup_age_recipient` column exists, nothing uses it yet). Device
  pairing and `GET /peer-cards` are built but have no tests of their own yet. No §16 rule depends
  on any of these. (The `openapi` drift helper was built in M2; see below.)

### Added for CypherLog (M2, 20 Dec 2026)

CypherLog is the first app on the crate. What it needed, none of it naming the app:

- **Record hooks.** `WriteCtx.before` is the record as it was (edit, soft delete, restore), `None`
  on create. `after_hard_delete(tx, state, record)` runs before the row goes (an app's own side
  tables). `list_filter(state, key, value)` gives an app its own list filters (a filter through a
  link or a parent's column); a key it doesn't know stays a `400`. `card(tx, state, caller, type,
  record)` takes the caller, so a card's counts and dates cover only what that caller can see
  (rule 2). `records::visible_in` is public, for an app's own visibility-checked routes.
- **`App.card_url`** gets the record rather than its id, so a child's card can open its parent's
  page.
- **`App.checks`**: an app's own consistency checks, run by `check` after the crate's; each returns
  one line per problem, and any line fails the check.
- **List paging fix.** The list cursor carries its sort value's SQLite type. It used to carry text,
  and an integer sort column (`position`) never compares equal or greater to text, so paging
  stopped after the first page whenever a type sorted by a number. CypherLog's kill drill found
  it; its `TestListsPageCompletely` guards it. The notes example sorts only by text.
- **Import IDs keyed by creator** (CypherLog P7, accepted by Sam 20 Dec 2026). Every record table
  has a column `creator_user_id TEXT NOT NULL REFERENCES users(id)`, the person behind the creating
  credential, and the `external_id` index and lookup are per (household, creator) rather than
  (household, owner). For a top-level record these are the same person. They differ for an app
  whose children take their parent's owner, where keying by owner let another member's hidden
  record answer for an import ID (rule 3). BACKEND §4 says "owner"; changing its wording would be
  a proposal in homebrew-transition.
- **Several addresses** (CypherLog P8, asked for by Sam 20 Dec 2026). `Config::also_urls`
  (`<APP>_ALSO_URLS`) lists the other addresses a server answers at; a StartOS box has a LAN, a
  tunnel and a Tor address at once. Cookie writes accept any of their origins and NIP-98 `u` any of
  them (see §3.5). BACKEND §3 / rule 11 say one public URL; changing that wording would be a
  proposal in homebrew-transition. CypherLog's `TestInvEveryConfiguredAddressIsOwn` guards it.
- **`openapi` helpers** in the testkit: `openapi_doc(app, routes, describe)` writes an OpenAPI 3.1
  document with each operation's credential in `x-access`, and `openapi_drift(doc, routes)` lists
  every (method, path, credential) that differs. Summaries are free text and not compared.

### Added for FiatLife (M1, 21 Dec 2026)

Accepted by Sam on 21 Dec 2026 as FiatLife's PROPOSALS F1–F4 and F12. None of it names the app.

- **`Kind::Timestamp`** (F4). ISO 8601 UTC with `Z` and at most three decimals; anything else is a
  `400`. Stored and answered with exactly three decimals, because mixed precision doesn't sort as
  text.
- **`job:<kind>` provenance** (F2). `jobs::caller(tx, ctx, user_id)` gives a job a caller that reaches
  what that person could change and signs `job:<kind>`. Its edits take an `expected_version` like
  anyone's. `importer:<name>` is signed the same way. Neither kind can come from a token.
- **Import writer** (F1). `records::import_rows` writes a run of rows in the caller's transaction:
  ids chosen by the importer (UUIDv7), references and links between rows in any order (cycles
  included), the source's `created_utc` and `updated_utc`, version 1, one change number per row
  (plus one per link, as on create). A repeated `external_id` answers `Existing` unchanged, and
  references to it in the run lead to the existing row. It takes a person, never a token. A hook's
  `validate` and `derive` run before the other rows may exist; `write_extras` and `after_write` run
  after all of them do. Foreign keys are deferred to the commit.
- **Per-person secrets** (F3). `secrets::store_user_credential` and `open_user_credential`: sealed to
  the row, person, household and kind; a former member's doesn't open; `/admin/credentials` never
  shows them. The app provides the person's routes.
- **Masked references** (F12). `Field::masked()` lets a reference name a record its writer can see
  but others may not, which the audience rule otherwise refuses. Someone who can't see the target
  gets `{"private": true}` in place of the id, everywhere the record is shown (JSON, feed, cards,
  search text, exports, MCP); a filter naming the target matches nothing; they can't set, replace or
  clear it, and sending the mask back leaves it alone. The target may change visibility freely, and
  each record naming it then takes a change number without a new version. This is a narrow exception
  to B §16 rule 1: it shows that a hidden record exists, and nothing else. Off unless a field asks.
  App hooks that receive a `Record` outside `card`, `search_text` and `read_extras` get the real id.
- **Always-shared types** (21 Dec 2026). `RecordType::always_shared()`: a record of the type is
  `household` when no visibility is sent, and `private` is refused (`400`, `visibility`) on create,
  edit and import. For records a household only makes sense of together.
- **Filters that know who asks** (21 Dec 2026). The list route calls `list_filter_for(state, caller,
  key, value)`, which by default is `list_filter`, so existing apps change nothing.
- **The notes example** gained `notes_0002` (`remind_utc`, `source_note_id`) to test these.

### Added for NoMoXcel (M1, 22 Dec 2026)

Accepted by Sam on 22 Dec 2026 as NoMoXcel's PROPOSALS N1 and N2. None of it names the app. All of it
is off unless an app asks, so an app that moves to this version changes nothing.

- **`Kind::Decimal { max_decimals }`** (N1). Like `Money`, with up to `max_decimals` digits after the
  point (30 at most) for figures that must keep every digit. Text only: a JSON number is a `400`,
  because it would pass through floating point. `Money` still takes 8.
- **Types only operations write** (N2). `RecordType::only_operations(&[Write::Create, …])`: no route is
  registered for those writes, so they answer `405`, or `404` for `/{id}/restore`, whose path is gone.
  They are missing from `openapi.json`. `Write::Delete` covers soft and hard delete and restore. A draft
  asking for one is a `400` (`record_type`) when made, changed or approved; an older one is kept and can
  be thrown away. App code can still call `records::create`, `edit`, `soft_delete`, `hard_delete` and
  `restore`. Deleting a parent still deletes its children, and link routes are unaffected.
- **A check before a restore** (N2). `RecordHooks::before_restore` can refuse, for the record and for
  each child that would come back with it; a refusal leaves everything deleted. It does nothing by
  default.

### Added for the health app (M1, 24 Dec 2026)

Accepted by Sam on 24 Dec 2026 as ERV's PROPOSALS E1, E2, E4 and E7. All of it is off unless an app asks,
except exact numbers, which every app gets.

- **Private types** (E1). `RecordType::private_by_default()`: `private` when no visibility is sent, however
  many members the household has; the owner may still share the record. `RecordType::always_private()`:
  `household` is refused as well (`400`, `visibility`) on create, edit, import and an approved draft. A
  credential that may not touch private records is refused, never given a shared one. Neither goes with
  `always_shared`, nor on a child, which takes its parent's visibility: the server doesn't start.
- **Larger JSON fields** (E2). `Field::max_json(bytes)` lets one list or object hold up to 1 MiB
  (`JSON_FIELD_MAX`). The default stays 64 KiB. A draft of such a type may be larger by as much as its
  fields ask for beyond the default; other drafts stay at 256 KiB. A request body still holds 2 MiB.
- **Exact numbers** (E4). `serde_json`'s `float_roundtrip` is on, so a JSON number comes back as the same
  double. Before, about one in six numbers with many digits changed in the last one.
- **Answers that depend on who asks** (E7). `RecordHooks::read_extras_for(tx, caller, rec, out)` runs last
  and may add keys or take them out, in every answer that shows the record: get, list, writes, the change
  feed, `/records`, drafts, MCP and exports. By default it is `read_extras`. `Caller::via_cookie` says the session
  came in the browser's cookie. Cards and search text have their own hooks, so an app that hides a part
  leaves it out there too.

### Damaged files and feed pages (27 Dec 2026)

ERV's PROPOSALS E8 and E9. Every app gets both; no answer changes.

- **An upload mends a damaged file.** An upload whose file is already stored is compared with it, and takes its
  place if they differ. The name is the hash of the content, so the upload is right by definition. Before, only a
  missing file was written again.
- **A feed page builds only what it sends.** It finds the next changes by number across every type and then loads
  those records. Before, it built up to a page of each type and dropped the rest.

### The bitcoin price (22 Dec 2026)

Accepted by Sam on 22 Dec 2026 as NoMoXcel's PROPOSALS N6. Off unless an app asks for it, so an app that
moves to this version changes nothing.

- **`bitcoin`** has an hourly job an app adds to its `jobs` and `scheduler`: `bitcoin::job` and
  `bitcoin::producer`. It asks the admin's own Mempool (`<APP>_MEMPOOL_URL`), then mempool.space, then
  Coinbase if the app says `or_coinbase()`, and keeps the first answer in `server_meta` as `btc_price_json`
  (`{usd, as_of_utc, source}`), unrounded. When nobody answers, the last one stays with its time.
  `<APP>_BTC_PRICE=off` stops every request.
- An app can hook a step of its own into the transaction that keeps the price, and says when it wants one.
- `Prices::mempools(path)` and `ask` let an app ask the same two Mempools for something else, such as past
  prices, under the same rules: public sources only by https and never at a local address, the admin's own
  only at a local address the outbound allowlist names.

### Test names

The ported tests are named `ts_<TimeStamp name>` as §6 says. The rule 16 test is
`ts_TestInvStoreMigrationCrashThenCleanStart`. Rule 19's extra TimeStamp tests are
`ts_TestInvStoreCLIRefusesMissingDataDir` and `ts_TestInvAuthBootstrapClosedOverHTTPAndRaceSafe`
(which also checks `reclaim`). The drills are `ts_TestDrillRestore` and `ts_TestDrillSIGKILLLoop`.

