//! Records (B §4, §6): the common columns, the registry of an app's record types, and the five
//! generic routes per type, so every app's records behave the same way.
//!
//! An app describes each table with a [`RecordType`]: its fields, its parent (if it is a child),
//! its list order and filters, and [`RecordHooks`] for the rules the crate leaves to it. The crate
//! does the rest: IDs, versions and `409`, change numbers and removals, soft and hard delete,
//! import IDs, unknown fields, visibility, children that follow their parent, and the audience
//! rule for references.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State as AxState};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, OptionalExtension, Transaction};
use serde_json::{json, Map, Value};

use crate::accounts::{household_tx, Household, Role};
use crate::auth::Caller;
use crate::db::next_change_seq;
use crate::error::{bad, ApiError, ApiResult};
use crate::routes::{json_object, Access, Ctx, RouteTable, Scope};
use crate::server::State;

/// The common column list (B §4), for documentation and the startup check.
pub const COMMON_COLUMNS: &[&str] = &[
    "id",
    "household_id",
    "owner_user_id",
    "visibility",
    "version",
    "change_seq",
    "created_utc",
    "updated_utc",
    "deleted_utc",
    "created_by",
    "updated_by",
    "external_id",
    "extensions_json",
];

/// Fields the API manages itself; a client sending them on create is ignored, on edit refused.
const RESERVED: &[&str] = &[
    "id",
    "ref",
    "household",
    "household_id",
    "owner_user_id",
    "version",
    "change_seq",
    "created_utc",
    "updated_utc",
    "deleted_utc",
    "deleted",
    "created_by",
    "updated_by",
    "extensions",
    "extensions_json",
    "expected_version",
    "links",
    "type",
    "pos",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditPolicy {
    /// Only a record's owner changes it (TimeStamp).
    OwnerOnly,
    /// Household records may be edited by any member who isn't a reader; soft delete and restore
    /// by the record's owner or a household owner (B §5).
    HouseholdContributors,
}

#[derive(Debug, Clone, Copy)]
pub enum Kind {
    /// One line, at most this many characters.
    Text(usize),
    /// Free text with newlines, at most this many characters.
    LongText(usize),
    Int { min: i64, max: i64 },
    Real { min: f64, max: f64 },
    Bool,
    /// `YYYY-MM-DD`.
    Date,
    /// An instant: ISO 8601 UTC with `Z`, to the millisecond at most. Stored and answered with
    /// exactly three decimals, so the text sorts as time.
    Timestamp,
    /// A plain decimal: `^-?[0-9]{1,15}(\.[0-9]{1,8})?$`.
    Money,
    /// A decimal that must keep every digit it was written with: like `Money`, with up to
    /// `max_decimals` digits after the point (30 at most). Text only: a JSON number would pass
    /// through floating point and lose digits.
    Decimal { max_decimals: u8 },
    /// ISO 4217, `BTC` or `SAT`.
    Currency,
    Enum(&'static [&'static str]),
    /// The id of another record of the named type in this app (a placement reference).
    Ref(&'static str),
    /// A JSON array (stored in `<name>_json`).
    JsonList,
    /// A JSON object (stored in `<name>_json`).
    JsonObject,
}

/// What a JSON field holds unless it asks for more.
pub const JSON_FIELD: usize = 64 * 1024;
/// The most a JSON field may ask for: a request body holds twice this.
pub const JSON_FIELD_MAX: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Field {
    pub name: &'static str,
    pub column: &'static str,
    pub kind: Kind,
    pub required: bool,
    /// Value used on create when the field is absent.
    pub default: Option<Value>,
    /// Set by the server (`derive`); clients can't send it.
    pub derived: bool,
    /// A reference that may name a record not everyone who sees this one can see. They get
    /// `{"private": true}` in place of the id (see [`Field::masked`]).
    pub masked: bool,
    /// The most bytes a JSON field may hold (see [`Field::max_json`]).
    pub max_json: usize,
}

impl Field {
    pub const fn new(name: &'static str, kind: Kind) -> Self {
        Field { name, column: name, kind, required: false, default: None, derived: false, masked: false, max_json: JSON_FIELD }
    }
    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }
    pub fn column(mut self, c: &'static str) -> Self {
        self.column = c;
        self
    }
    pub fn default(mut self, v: Value) -> Self {
        self.default = Some(v);
        self
    }
    pub fn derived(mut self) -> Self {
        self.derived = true;
        self
    }
    /// Let this reference name a record the writer can see but others may not. Only for
    /// [`Kind::Ref`] fields that aren't the parent. A caller who can't see the target gets
    /// `{"private": true}` and can't set, replace or clear it.
    pub fn masked(mut self) -> Self {
        self.masked = true;
        self
    }
    /// Let a JSON field hold up to `bytes`, at most [`JSON_FIELD_MAX`]. The default is
    /// [`JSON_FIELD`]. Only for [`Kind::JsonList`] and [`Kind::JsonObject`].
    pub fn max_json(mut self, bytes: usize) -> Self {
        self.max_json = bytes;
        self
    }
    /// A list stored as `<name>_json`.
    pub fn list(name: &'static str, column: &'static str) -> Self {
        Field::new(name, Kind::JsonList).column(column).default(json!([]))
    }
}

/// A card's content (TS §12.4); the crate adds `ref`, `household`, `type` and `url`.
#[derive(Debug, Clone, Default)]
pub struct CardParts {
    pub title: String,
    pub summary: Option<String>,
    pub icon: Option<String>,
    pub date: Option<String>,
    pub figures: Vec<(String, String)>,
}

/// A record as loaded.
#[derive(Debug, Clone)]
pub struct Record {
    pub rtype: &'static str,
    pub id: String,
    pub household_id: String,
    pub owner_user_id: String,
    pub visibility: String,
    pub version: i64,
    pub change_seq: i64,
    pub created_utc: String,
    pub updated_utc: String,
    pub deleted_utc: Option<String>,
    pub created_by: String,
    pub updated_by: String,
    pub external_id: Option<String>,
    pub fields: Map<String, Value>,
    pub extensions: Map<String, Value>,
}

impl Record {
    pub fn str(&self, f: &str) -> Option<&str> {
        self.fields.get(f).and_then(Value::as_str)
    }
}

/// What a hook may look at while a write is in progress.
pub struct WriteCtx<'a> {
    pub state: &'a State,
    pub caller: &'a Caller,
    pub household: &'a Household,
    pub today: String,
    /// The record as it was before this write: `None` on create.
    pub before: Option<&'a Record>,
}

/// What a client can do to a record of a type (see [`RecordType::only_operations`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Write {
    Create,
    Edit,
    /// Soft and hard delete, and restore, which undoes one.
    Delete,
}

/// Rules the crate leaves to the app.
pub trait RecordHooks: Send + Sync {
    /// Checks on the whole record after merging (cross-field rules). Runs before anything is written.
    fn validate(&self, _rec: &Map<String, Value>) -> ApiResult<()> {
        Ok(())
    }
    /// Fill server-computed fields (`derived`) inside the write transaction.
    fn derive(&self, _tx: &Transaction<'_>, _ctx: &WriteCtx<'_>, _rec: &mut Map<String, Value>) -> ApiResult<()> {
        Ok(())
    }
    /// After the row is written (same transaction): update other rows that depend on it.
    fn after_write(&self, _tx: &Transaction<'_>, _ctx: &WriteCtx<'_>, _rec: &Record) -> ApiResult<()> {
        Ok(())
    }
    /// Before a deleted record comes back, in the same transaction: an error refuses the whole
    /// restore. Children restored with their parent each get their own call, after the parent's row
    /// is back.
    fn before_restore(&self, _tx: &Transaction<'_>, _ctx: &WriteCtx<'_>, _rec: &Record) -> ApiResult<()> {
        Ok(())
    }
    /// After a hard delete of this record (its children each get their own call first), in the same
    /// transaction: remove app rows that belong to it, or update what depended on it.
    fn after_hard_delete(&self, _tx: &Transaction<'_>, _s: &State, _rec: &Record) -> ApiResult<()> {
        Ok(())
    }
    /// A list filter the app handles itself (`?covers=<ref>`): a SQL condition on the table aliased
    /// `r`, with its parameters. `None`: not this app's filter (it is ignored).
    fn list_filter(&self, _s: &State, _key: &str, _value: &str) -> Option<ApiResult<(String, Vec<SqlValue>)>> {
        None
    }
    /// A filter whose meaning depends on who asks (`?whose=me`). The list route calls this one; by
    /// default it is [`RecordHooks::list_filter`].
    fn list_filter_for(&self, s: &State, _caller: &Caller, key: &str, value: &str) -> Option<ApiResult<(String, Vec<SqlValue>)>> {
        self.list_filter(s, key, value)
    }
    /// Body keys the app handles itself (`files`), passed to `write_extras` after the row exists.
    fn extra_keys(&self) -> &'static [&'static str] {
        &[]
    }
    fn write_extras(
        &self,
        _tx: &Transaction<'_>,
        _ctx: &WriteCtx<'_>,
        _rec: &Record,
        _extras: &Map<String, Value>,
        _create: bool,
    ) -> ApiResult<()> {
        Ok(())
    }
    /// Extra keys added to the record's JSON (`files`).
    fn read_extras(&self, _tx: &Transaction<'_>, _rec: &Record, _out: &mut Map<String, Value>) -> rusqlite::Result<()> {
        Ok(())
    }
    /// Like `read_extras`, for an answer that depends on who asks. It runs last, so it may also take
    /// keys out of `out`: a part its owner didn't share, or one a browser shouldn't get
    /// ([`Caller::via_cookie`]). Every route that shows the record calls this one, the change feed
    /// included; by default it is [`RecordHooks::read_extras`]. Cards and search text have hooks of
    /// their own.
    fn read_extras_for(&self, tx: &Transaction<'_>, _caller: &Caller, rec: &Record, out: &mut Map<String, Value>) -> rusqlite::Result<()> {
        self.read_extras(tx, rec, out)
    }
    /// The card's content. Default: the first text field, no summary. Anything counted, summed or
    /// named from other records must be limited to what `caller` can see (B §16 rule 2).
    fn card(&self, _tx: &Transaction<'_>, _s: &State, _caller: &Caller, rt: &RecordType, rec: &Record) -> CardParts {
        let title = rt
            .fields
            .iter()
            .find(|f| matches!(f.kind, Kind::Text(_)))
            .and_then(|f| rec.str(f.name))
            .unwrap_or("")
            .to_string();
        CardParts { title, icon: Some(rt.name.to_string()), ..Default::default() }
    }
    /// Text searched by `search`.
    fn search_text(&self, rt: &RecordType, rec: &Record) -> String {
        rt.fields
            .iter()
            .filter(|f| matches!(f.kind, Kind::Text(_) | Kind::LongText(_)))
            .filter_map(|f| rec.str(f.name))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Hooks that change nothing.
pub struct NoHooks;
impl RecordHooks for NoHooks {}

#[derive(Clone)]
pub struct Parent {
    /// The column naming the parent (`project_id`).
    pub field: &'static str,
    /// The parent's record type name.
    pub rtype: &'static str,
}

#[derive(Clone)]
pub struct Order {
    /// A column; NULLs sort as ''.
    pub column: &'static str,
    pub desc: bool,
}

#[derive(Clone)]
pub struct RecordType {
    /// Ref type (`property`).
    pub name: &'static str,
    /// Route plural (`properties`, `work-logs`).
    pub plural: &'static str,
    pub table: &'static str,
    pub fields: Vec<Field>,
    pub parent: Option<Parent>,
    pub order: Order,
    /// Fields usable as `?field=value` list filters.
    pub filters: Vec<&'static str>,
    /// A yes/no field hiding the record from lists unless `include_archived=true`.
    pub archived_field: Option<&'static str>,
    /// Always `household` (see [`RecordType::always_shared`]).
    pub always_shared: bool,
    /// `private` unless the request says otherwise (see [`RecordType::private_by_default`]).
    pub private_by_default: bool,
    /// Always `private` (see [`RecordType::always_private`]).
    pub always_private: bool,
    /// Writes no route or draft offers (see [`RecordType::only_operations`]). Empty by default.
    pub closed: Vec<Write>,
    pub hooks: Arc<dyn RecordHooks>,
}

impl RecordType {
    pub fn new(name: &'static str, plural: &'static str, table: &'static str, fields: Vec<Field>) -> Self {
        RecordType {
            name,
            plural,
            table,
            fields,
            parent: None,
            order: Order { column: "created_utc", desc: true },
            filters: vec![],
            archived_field: None,
            always_shared: false,
            private_by_default: false,
            always_private: false,
            closed: vec![],
            hooks: Arc::new(NoHooks),
        }
    }
    pub fn child_of(mut self, field: &'static str, rtype: &'static str) -> Self {
        self.parent = Some(Parent { field, rtype });
        if !self.filters.contains(&field) {
            self.filters.push(field);
        }
        self
    }
    pub fn order_by(mut self, column: &'static str, desc: bool) -> Self {
        self.order = Order { column, desc };
        self
    }
    pub fn filters(mut self, f: &[&'static str]) -> Self {
        for x in f {
            if !self.filters.contains(x) {
                self.filters.push(x);
            }
        }
        self
    }
    pub fn archived(mut self, f: &'static str) -> Self {
        self.archived_field = Some(f);
        self
    }
    /// Every record of this type is shared with the household: that is what one gets when no
    /// visibility is sent, and `private` is refused on create, edit and import.
    pub fn always_shared(mut self) -> Self {
        self.always_shared = true;
        self
    }
    /// A record of this type is `private` when no visibility is sent, however many members the
    /// household has. Its owner may still share it.
    pub fn private_by_default(mut self) -> Self {
        self.private_by_default = true;
        self
    }
    /// A record of this type is only ever its owner's: `private` when no visibility is sent, and
    /// `household` is refused on create, edit and import.
    pub fn always_private(mut self) -> Self {
        self.always_private = true;
        self
    }
    /// Leave these writes to the app's own operations, for records that must add up with others: no
    /// route is registered for them and no draft may ask for them. App code can still call
    /// [`create`], [`edit`], [`soft_delete`], [`hard_delete`] and [`restore`]. Deleting a parent still
    /// deletes its children, so close the parent's type too where that matters.
    pub fn only_operations(mut self, writes: &[Write]) -> Self {
        self.closed.extend_from_slice(writes);
        self
    }
    /// Whether this type never has visibility `v`.
    fn refuses_visibility(&self, v: &str) -> bool {
        (self.always_shared && v == "private") || (self.always_private && v == "household")
    }
    /// The most bytes a draft of this type may hold: 256 KiB, and more where a field asks for more.
    pub(crate) fn max_draft(&self) -> usize {
        const DRAFT: usize = 256 * 1024;
        DRAFT + self.fields.iter().map(|f| f.max_json.saturating_sub(JSON_FIELD)).sum::<usize>()
    }
    /// Whether the public routes and drafts offer this write.
    pub fn offers(&self, w: Write) -> bool {
        !self.closed.contains(&w)
    }
    pub fn hooks(mut self, h: impl RecordHooks + 'static) -> Self {
        self.hooks = Arc::new(h);
        self
    }
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }
    /// The JSON key for a list answer: the plural with `_` for `-`.
    pub fn list_key(&self) -> String {
        self.plural.replace('-', "_")
    }
    pub fn select_cols(&self) -> String {
        let mut c: Vec<String> = COMMON_COLUMNS.iter().map(|s| s.to_string()).collect();
        c.extend(self.fields.iter().map(|f| f.column.to_string()));
        c.join(", ")
    }
}

// ---- Values ----

fn valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let (Ok(y), Ok(m), Ok(d)) = (s[0..4].parse::<i32>(), s[5..7].parse::<u8>(), s[8..10].parse::<u8>()) else {
        return false;
    };
    let Ok(month) = time::Month::try_from(m) else { return false };
    time::Date::from_calendar_date(y, month, d).is_ok()
}

pub fn valid_money(s: &str) -> bool {
    valid_decimal(s, 8)
}

/// A plain decimal with up to 15 digits before the point and `max_decimals` after it (30 at most).
pub fn valid_decimal(s: &str, max_decimals: u8) -> bool {
    let t = s.strip_prefix('-').unwrap_or(s);
    let mut parts = t.splitn(2, '.');
    let int = parts.next().unwrap_or("");
    let frac = parts.next();
    (1..=15).contains(&int.len())
        && int.bytes().all(|b| b.is_ascii_digit())
        && frac.map(|f| (1..=usize::from(max_decimals.min(30))).contains(&f.len()) && f.bytes().all(|b| b.is_ascii_digit())).unwrap_or(true)
}

fn valid_currency(s: &str) -> bool {
    (s.len() == 3 && s.bytes().all(|b| b.is_ascii_uppercase())) || s == "SAT"
}

/// Check one value against its field. `Ok(None)` stores NULL.
fn check_value(f: &Field, v: &Value) -> ApiResult<Option<SqlValue>> {
    let bad = || ApiError::Validation(f.name.to_string());
    if v.is_null() {
        return if f.required { Err(bad()) } else { Ok(None) };
    }
    let out = match f.kind {
        Kind::Text(max) => {
            let s = v.as_str().ok_or_else(bad)?;
            if s.chars().count() > max || crate::util::has_controls(s, false) || (f.required && s.trim().is_empty()) {
                return Err(bad());
            }
            SqlValue::Text(s.to_string())
        }
        Kind::LongText(max) => {
            let s = v.as_str().ok_or_else(bad)?;
            if s.chars().count() > max || crate::util::has_controls(s, true) || (f.required && s.trim().is_empty()) {
                return Err(bad());
            }
            SqlValue::Text(s.to_string())
        }
        Kind::Int { min, max } => {
            let n = v.as_i64().ok_or_else(bad)?;
            if n < min || n > max {
                return Err(bad());
            }
            SqlValue::Integer(n)
        }
        Kind::Real { min, max } => {
            let n = v.as_f64().ok_or_else(bad)?;
            if !n.is_finite() || n < min || n > max {
                return Err(bad());
            }
            SqlValue::Real(n)
        }
        Kind::Bool => SqlValue::Integer(v.as_bool().ok_or_else(bad)? as i64),
        Kind::Date => {
            let s = v.as_str().ok_or_else(bad)?;
            if !valid_date(s) {
                return Err(bad());
            }
            SqlValue::Text(s.to_string())
        }
        Kind::Timestamp => SqlValue::Text(v.as_str().and_then(crate::clock::normalize_utc).ok_or_else(bad)?),
        Kind::Money => {
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => return Err(bad()),
            };
            if !valid_money(&s) {
                return Err(bad());
            }
            SqlValue::Text(s)
        }
        Kind::Decimal { max_decimals } => {
            let s = v.as_str().ok_or_else(bad)?;
            if !valid_decimal(s, max_decimals) {
                return Err(bad());
            }
            SqlValue::Text(s.to_string())
        }
        Kind::Currency => {
            let s = v.as_str().ok_or_else(bad)?;
            if !valid_currency(s) {
                return Err(bad());
            }
            SqlValue::Text(s.to_string())
        }
        Kind::Enum(opts) => {
            let s = v.as_str().ok_or_else(bad)?;
            if !opts.contains(&s) {
                return Err(bad());
            }
            SqlValue::Text(s.to_string())
        }
        Kind::Ref(_) => {
            let s = v.as_str().ok_or_else(bad)?;
            if s.len() > 64 || uuid::Uuid::parse_str(s).is_err() {
                return Err(ApiError::Validation("unknown record reference".into()));
            }
            SqlValue::Text(s.to_ascii_lowercase())
        }
        Kind::JsonList => {
            if !v.is_array() {
                return Err(bad());
            }
            let t = v.to_string();
            if t.len() > f.max_json {
                return Err(bad());
            }
            SqlValue::Text(t)
        }
        Kind::JsonObject => {
            if !v.is_object() {
                return Err(bad());
            }
            let t = v.to_string();
            if t.len() > f.max_json {
                return Err(bad());
            }
            SqlValue::Text(t)
        }
    };
    Ok(Some(out))
}

/// A checked value as it is kept: ids in lower case, timestamps in their one form.
fn canonical(f: &Field, v: Value) -> Value {
    match (f.kind, &v) {
        (Kind::Ref(_), Value::String(id)) => json!(id.to_ascii_lowercase()),
        (Kind::Timestamp, Value::String(t)) => crate::clock::normalize_utc(t).map(Value::String).unwrap_or(v),
        _ => v,
    }
}

fn sql_to_json(f: &Field, v: SqlValue) -> Value {
    match (f.kind, v) {
        (_, SqlValue::Null) => Value::Null,
        (Kind::Bool, SqlValue::Integer(i)) => Value::Bool(i != 0),
        (Kind::JsonList | Kind::JsonObject, SqlValue::Text(t)) => serde_json::from_str(&t).unwrap_or(Value::Null),
        (_, SqlValue::Integer(i)) => json!(i),
        (_, SqlValue::Real(r)) => json!(r),
        (_, SqlValue::Text(t)) => Value::String(t),
        (_, SqlValue::Blob(_)) => Value::Null,
    }
}

// ---- Loading and visibility ----

pub fn load(tx: &Transaction<'_>, rt: &RecordType, id: &str) -> rusqlite::Result<Option<Record>> {
    let sql = format!("SELECT {} FROM {} WHERE id = ?1", rt.select_cols(), rt.table);
    tx.prepare_cached(&sql)?.query_row([id], |r| row_to_record(rt, r)).optional()
}

pub fn row_to_record(rt: &RecordType, r: &rusqlite::Row<'_>) -> rusqlite::Result<Record> {
    let mut fields = Map::new();
    for (i, f) in rt.fields.iter().enumerate() {
        let v: SqlValue = r.get(COMMON_COLUMNS.len() + i)?;
        fields.insert(f.name.to_string(), sql_to_json(f, v));
    }
    let ext: String = r.get(12)?;
    Ok(Record {
        rtype: rt.name,
        id: r.get(0)?,
        household_id: r.get(1)?,
        owner_user_id: r.get(2)?,
        visibility: r.get(3)?,
        version: r.get(4)?,
        change_seq: r.get(5)?,
        created_utc: r.get(6)?,
        updated_utc: r.get(7)?,
        deleted_utc: r.get(8)?,
        created_by: r.get(9)?,
        updated_by: r.get(10)?,
        external_id: r.get(11)?,
        fields,
        extensions: serde_json::from_str(&ext).unwrap_or_default(),
    })
}

/// The list rule: the caller is a member of the record's household, their token allows it and its
/// visibility, and it is `household` or theirs. Soft-deleted records are not visible.
pub fn can_see(tx: &Transaction<'_>, caller: &Caller, rec: &Record) -> rusqlite::Result<bool> {
    if rec.deleted_utc.is_some() {
        return Ok(false);
    }
    can_see_ignoring_delete(tx, caller, rec)
}

pub fn can_see_ignoring_delete(tx: &Transaction<'_>, caller: &Caller, rec: &Record) -> rusqlite::Result<bool> {
    if crate::accounts::role_in(tx, caller, &rec.household_id)?.is_none() {
        return Ok(false);
    }
    if !caller.allows_visibility(&rec.visibility) {
        return Ok(false);
    }
    Ok(rec.visibility == "household" || rec.owner_user_id == caller.user_id)
}

/// SQL for the list rule on a table aliased `r`, with parameters (`?caller`, then the two flags).
fn visible_sql(caller: &Caller) -> (String, Vec<SqlValue>) {
    let mut parts = vec![];
    let mut p = vec![];
    if caller.vis_household {
        parts.push("r.visibility = 'household'".to_string());
    }
    if caller.vis_private {
        parts.push("(r.visibility = 'private' AND r.owner_user_id = ?)".to_string());
        p.push(SqlValue::Text(caller.user_id.clone()));
    }
    if parts.is_empty() {
        return ("0".into(), p);
    }
    (format!("({})", parts.join(" OR ")), p)
}

pub fn visible_clause(caller: &Caller) -> (String, Vec<SqlValue>) {
    visible_sql(caller)
}

/// Find a record of any registered type by id.
pub fn find_any<'a>(tx: &Transaction<'_>, s: &'a State, id: &str) -> rusqlite::Result<Option<(&'a RecordType, Record)>> {
    for rt in &s.app.records {
        if let Some(r) = load(tx, rt, id)? {
            return Ok(Some((rt, r)));
        }
    }
    Ok(None)
}

/// Parse `<app>:<type>:<id>` (B §4): malformed → `None`.
pub fn parse_ref(r: &str) -> Option<(&str, &str, &str)> {
    if r.len() > 300 || r.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let mut it = r.splitn(3, ':');
    let (a, t, i) = (it.next()?, it.next()?, it.next()?);
    if a.is_empty() || t.is_empty() || i.is_empty() {
        return None;
    }
    Some((a, t, i))
}

/// The record a ref names in this app, if the caller can see it. Malformed refs are `Err`.
pub fn resolve_ref<'a>(
    tx: &Transaction<'_>,
    s: &'a State,
    caller: &Caller,
    r: &str,
) -> ApiResult<Option<(&'a RecordType, Record)>> {
    let (app, t, id) = parse_ref(r).ok_or(ApiError::BadRequest(bad::REF))?;
    if app != s.app.name {
        return Ok(None);
    }
    let Some(rt) = s.app.record(t) else { return Ok(None) };
    let Some(rec) = load(tx, rt, id)? else { return Ok(None) };
    if !can_see(tx, caller, &rec)? {
        return Ok(None);
    }
    Ok(Some((rt, rec)))
}

// ---- Masked references ----

/// What a masked reference shows someone who can't see its target.
fn mask() -> Value {
    json!({"private": true})
}

/// Whether the masked field `f` of `rec` names a record this caller can't see. A soft-deleted target
/// counts as it did before, so deleting it tells nobody anything.
fn is_masked(tx: &Transaction<'_>, s: &State, caller: &Caller, f: &Field, rec: &Record) -> rusqlite::Result<bool> {
    let (true, Kind::Ref(t), Some(id)) = (f.masked, f.kind, rec.str(f.name)) else { return Ok(false) };
    target_hidden(tx, s, caller, t, id)
}

fn target_hidden(tx: &Transaction<'_>, s: &State, caller: &Caller, rtype: &str, id: &str) -> rusqlite::Result<bool> {
    let Some(trt) = s.app.record(rtype) else { return Ok(true) };
    match load(tx, trt, id)? {
        Some(t) => Ok(!can_see_ignoring_delete(tx, caller, &t)?),
        None => Ok(true),
    }
}

/// `rec` with every masked reference this caller can't follow replaced by the mask: what goes to
/// JSON, cards and search.
pub fn as_seen_by<'r>(tx: &Transaction<'_>, s: &State, caller: &Caller, rt: &RecordType, rec: &'r Record) -> rusqlite::Result<Cow<'r, Record>> {
    let mut out = Cow::Borrowed(rec);
    for f in &rt.fields {
        if is_masked(tx, s, caller, f, rec)? {
            out.to_mut().fields.insert(f.name.into(), mask());
        }
    }
    Ok(out)
}

/// Records naming `rec` through a masked field read differently once its visibility changes, so each
/// takes a change number. They weren't edited: their versions stay.
fn touch_masked_referrers(tx: &Transaction<'_>, s: &State, rt: &RecordType, rec: &Record) -> rusqlite::Result<()> {
    for other in &s.app.records {
        for f in other.fields.iter().filter(|f| f.masked && matches!(f.kind, Kind::Ref(t) if t == rt.name)) {
            let mut st = tx.prepare(&format!("SELECT id FROM {} WHERE {} = ?1 AND deleted_utc IS NULL", other.table, f.column))?;
            let ids = st.query_map([&rec.id], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
            for id in ids {
                touch(tx, other, &id)?;
            }
        }
    }
    Ok(())
}

// ---- JSON out ----

/// A record as the API shows it (B §6).
pub fn to_json(tx: &Transaction<'_>, s: &State, caller: &Caller, rt: &RecordType, rec: &Record, slug: &str) -> rusqlite::Result<Value> {
    let rec = &*as_seen_by(tx, s, caller, rt, rec)?;
    let mut m = Map::new();
    // Unknown fields first, so known fields always win on a clash.
    for (k, v) in &rec.extensions {
        m.insert(k.clone(), v.clone());
    }
    m.insert("id".into(), json!(rec.id));
    m.insert("ref".into(), json!(s.ref_of(rt.name, &rec.id)));
    m.insert("type".into(), json!(rt.name));
    m.insert("household".into(), json!(slug));
    m.insert("owner_user_id".into(), json!(rec.owner_user_id));
    m.insert("visibility".into(), json!(rec.visibility));
    m.insert("version".into(), json!(rec.version));
    m.insert("created_utc".into(), json!(rec.created_utc));
    m.insert("updated_utc".into(), json!(rec.updated_utc));
    m.insert("deleted_utc".into(), json!(rec.deleted_utc));
    m.insert("created_by".into(), json!(rec.created_by));
    m.insert("updated_by".into(), json!(rec.updated_by));
    m.insert("external_id".into(), json!(rec.external_id));
    for (k, v) in &rec.fields {
        m.insert(k.clone(), v.clone());
    }
    m.insert("extensions".into(), Value::Object(rec.extensions.clone()));
    m.insert("links".into(), Value::Array(crate::interop::visible_links(tx, s, caller, rt.name, &rec.id)?));
    rt.hooks.read_extras_for(tx, caller, rec, &mut m)?;
    Ok(Value::Object(m))
}

// ---- Writing ----

fn may_edit(policy: EditPolicy, caller: &Caller, role: Role, rec: &Record) -> bool {
    if !role.writes() {
        return false;
    }
    if rec.owner_user_id == caller.user_id {
        return true;
    }
    policy == EditPolicy::HouseholdContributors && rec.visibility == "household"
}

fn may_delete(policy: EditPolicy, caller: &Caller, role: Role, rec: &Record) -> bool {
    if !role.writes() {
        return false;
    }
    if rec.owner_user_id == caller.user_id {
        return true;
    }
    policy == EditPolicy::HouseholdContributors && rec.visibility == "household" && role == Role::Owner
}

/// The audience rule (TS §12.4): a record with `visibility`, owned by
/// `owner`, may name `target` only if everyone who can see the first can see the second.
fn audience_ok(visibility: &str, owner: &str, household_id: &str, target: &Record) -> bool {
    if target.household_id != household_id || target.deleted_utc.is_some() {
        return false;
    }
    match visibility {
        "household" => target.visibility == "household",
        _ => target.visibility == "household" || target.owner_user_id == owner,
    }
}

fn unknown_ref() -> ApiError {
    ApiError::Validation("unknown record reference".into())
}

/// Check every placement reference in `values` against the audience rule.
fn check_refs(
    tx: &Transaction<'_>,
    s: &State,
    caller: &Caller,
    rt: &RecordType,
    values: &Map<String, Value>,
    visibility: &str,
    owner: &str,
    household_id: &str,
) -> ApiResult<()> {
    for f in &rt.fields {
        let Kind::Ref(target_type) = f.kind else { continue };
        if rt.parent.as_ref().map(|p| p.field) == Some(f.name) {
            continue;
        }
        let Some(Value::String(id)) = values.get(f.name) else { continue };
        let trt = s.app.record(target_type).ok_or_else(unknown_ref)?;
        let target = load(tx, trt, id)?.ok_or_else(unknown_ref)?;
        // A masked field needs only a target its writer can see: the others get the mask.
        let ok = if f.masked {
            target.household_id == household_id && target.deleted_utc.is_none()
        } else {
            audience_ok(visibility, owner, household_id, &target)
        };
        if !ok || !can_see(tx, caller, &target)? {
            return Err(unknown_ref());
        }
    }
    Ok(())
}

/// Links given on create or edit: `[{ref, relation?}]`.
pub fn parse_links(v: &Value) -> ApiResult<Vec<(String, String)>> {
    let arr = v.as_array().ok_or(ApiError::Validation("links".into()))?;
    if arr.len() > 200 {
        return Err(ApiError::Validation("links".into()));
    }
    let mut out = vec![];
    let mut seen = HashSet::new();
    for l in arr {
        let r = l.get("ref").and_then(Value::as_str).ok_or(ApiError::Validation("links".into()))?;
        if parse_ref(r).is_none() {
            return Err(ApiError::BadRequest(bad::REF));
        }
        let rel = crate::interop::relation(l.get("relation"))?;
        if seen.insert((r.to_string(), rel.clone())) {
            out.push((r.to_string(), rel));
        }
    }
    Ok(out)
}

fn split_body(
    rt: &RecordType,
    body: Map<String, Value>,
) -> (Map<String, Value>, Map<String, Value>, Map<String, Value>, Map<String, Value>) {
    // (known fields, control keys, app extras, unknown)
    let mut known = Map::new();
    let mut control = Map::new();
    let mut extras = Map::new();
    let mut unknown = Map::new();
    let extra_keys = rt.hooks.extra_keys();
    for (k, v) in body {
        if rt.field(&k).is_some() {
            known.insert(k, v);
        } else if ["visibility", "external_id", "expected_version", "links"].contains(&k.as_str()) {
            control.insert(k, v);
        } else if extra_keys.contains(&k.as_str()) {
            extras.insert(k, v);
        } else if !RESERVED.contains(&k.as_str()) {
            unknown.insert(k, v);
        }
    }
    (known, control, extras, unknown)
}

fn valid_external_id(s: &str) -> bool {
    let Some((sys, id)) = s.split_once(':') else { return false };
    !sys.is_empty() && !id.is_empty() && s.len() <= 200 && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The visibility a new record gets when none is sent: `household` when the household has other
/// members, `private` when the person is alone in it.
fn default_visibility(tx: &Transaction<'_>, household_id: &str) -> rusqlite::Result<&'static str> {
    let n: i64 = tx.query_row("SELECT count(*) FROM household_members WHERE household_id = ?1", [household_id], |r| r.get(0))?;
    Ok(if n > 1 { "household" } else { "private" })
}

pub enum Created {
    New(Record),
    /// A repeated `external_id`: the existing record, unchanged.
    Existing(Record),
}

fn by_external_id(tx: &Transaction<'_>, rt: &RecordType, household_id: &str, creator: &str, e: &str) -> rusqlite::Result<Option<Record>> {
    let sql = format!(
        "SELECT {} FROM {} WHERE household_id = ?1 AND creator_user_id = ?2 AND external_id = ?3 AND deleted_utc IS NULL",
        rt.select_cols(),
        rt.table
    );
    tx.query_row(&sql, params![household_id, creator, e], |r| row_to_record(rt, r)).optional()
}

/// A new record's values: defaults, then what was sent, each checked and in its stored form.
fn new_values(rt: &RecordType, known: &Map<String, Value>) -> ApiResult<Map<String, Value>> {
    let mut values = Map::new();
    for f in &rt.fields {
        if f.derived {
            if known.contains_key(f.name) {
                return Err(ApiError::Validation(format!("{} can't be changed", f.name)));
            }
            continue;
        }
        let v = known.get(f.name).or(f.default.as_ref());
        check_value(f, v.unwrap_or(&Value::Null))?;
        if let Some(v) = v {
            values.insert(f.name.into(), canonical(f, v.clone()));
        }
    }
    Ok(values)
}

/// The columns of a new row that aren't the app's fields.
struct NewRow {
    id: String,
    owner: String,
    visibility: String,
    created_utc: String,
    updated_utc: String,
    external_id: Option<String>,
    unknown: Map<String, Value>,
}

/// Insert one checked row at version 1, taking one change number.
fn insert(tx: &Transaction<'_>, caller: &Caller, h: &Household, rt: &RecordType, new: NewRow, values: &Map<String, Value>) -> ApiResult<Record> {
    let seq = next_change_seq(tx)?;
    let prov = caller.provenance();
    let mut cols: Vec<String> = COMMON_COLUMNS.iter().map(|c| c.to_string()).collect();
    let mut vals: Vec<SqlValue> = vec![
        SqlValue::Text(new.id.clone()),
        SqlValue::Text(h.id.clone()),
        SqlValue::Text(new.owner),
        SqlValue::Text(new.visibility),
        SqlValue::Integer(1),
        SqlValue::Integer(seq),
        SqlValue::Text(new.created_utc),
        SqlValue::Text(new.updated_utc),
        SqlValue::Null,
        SqlValue::Text(prov.clone()),
        SqlValue::Text(prov),
        new.external_id.map(SqlValue::Text).unwrap_or(SqlValue::Null),
        SqlValue::Text(Value::Object(new.unknown).to_string()),
    ];
    for f in &rt.fields {
        cols.push(f.column.to_string());
        let v = values.get(f.name).unwrap_or(&Value::Null);
        vals.push(if f.derived { json_to_sql(f, v) } else { check_value(f, v)?.unwrap_or(SqlValue::Null) });
    }
    cols.push("creator_user_id".into());
    vals.push(SqlValue::Text(caller.user_id.clone()));
    let ph = (1..=cols.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ");
    tx.execute(&format!("INSERT INTO {} ({}) VALUES ({ph})", rt.table, cols.join(", ")), params_from_iter(vals))
        .map_err(constraint_conflict)?;
    load(tx, rt, &new.id)?.ok_or_else(|| ApiError::internal("record vanished"))
}

/// A new record's owner and visibility: a child takes its parent's; otherwise the caller owns it.
fn owner_and_visibility(
    tx: &Transaction<'_>,
    s: &State,
    caller: &Caller,
    h: &Household,
    rt: &RecordType,
    known: &Map<String, Value>,
    control: &Map<String, Value>,
) -> ApiResult<(String, String)> {
    let (owner, visibility) = if let Some(p) = &rt.parent {
        let pid = known.get(p.field).and_then(Value::as_str).ok_or_else(|| ApiError::Validation(p.field.into()))?;
        let prt = s.app.record(p.rtype).ok_or_else(unknown_ref)?;
        let parent = load(tx, prt, &pid.to_ascii_lowercase())?.ok_or_else(unknown_ref)?;
        if parent.household_id != h.id || !can_see(tx, caller, &parent)? {
            return Err(unknown_ref());
        }
        if !may_edit(s.app.edit_policy, caller, h.role, &parent) {
            return Err(ApiError::Forbidden);
        }
        if control.get("visibility").is_some_and(|v| !v.is_null() && v.as_str() != Some(parent.visibility.as_str())) {
            return Err(ApiError::Validation("visibility can't be changed".into()));
        }
        (parent.owner_user_id.clone(), parent.visibility.clone())
    } else {
        let vis = match control.get("visibility") {
            None | Some(Value::Null) if rt.always_shared => "household".to_string(),
            None | Some(Value::Null) if rt.private_by_default || rt.always_private => "private".to_string(),
            None | Some(Value::Null) => default_visibility(tx, &h.id)?.to_string(),
            Some(Value::String(v)) if rt.refuses_visibility(v) => return Err(ApiError::Validation("visibility".into())),
            Some(Value::String(v)) if v == "private" || v == "household" => v.clone(),
            _ => return Err(ApiError::Validation("visibility".into())),
        };
        (caller.user_id.clone(), vis)
    };
    if !caller.allows_visibility(&visibility) {
        return Err(ApiError::Validation("visibility".into()));
    }
    Ok((owner, visibility))
}

/// Create a record from a JSON body (the route and draft Approve both call this).
pub fn create(
    tx: &Transaction<'_>,
    s: &State,
    caller: &Caller,
    h: &Household,
    rt: &RecordType,
    body: Map<String, Value>,
) -> ApiResult<Created> {
    if !h.role.writes() {
        return Err(ApiError::Forbidden);
    }
    let (known, control, extras, unknown) = split_body(rt, body);
    let now = s.now();
    let (owner, visibility) = owner_and_visibility(tx, s, caller, h, rt, &known, &control)?;
    let external_id = match control.get("external_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(e)) if valid_external_id(e) => Some(e.clone()),
        _ => return Err(ApiError::Validation("external_id".into())),
    };
    // Import IDs (TS §8 mechanism 4): per (household, creator), whatever the visibility. The
    // creator is the person behind the credential; for a top-level record that is its owner, but
    // a child takes its parent's owner, and keying by owner would let another member's hidden
    // record answer for it (rule 3).
    if let Some(e) = &external_id {
        if let Some(rec) = by_external_id(tx, rt, &h.id, &caller.user_id, e)? {
            return if can_see(tx, caller, &rec)? { Ok(Created::Existing(rec)) } else { Err(ApiError::Conflict) };
        }
    }
    let mut values = new_values(rt, &known)?;
    let links = match control.get("links") {
        None | Some(Value::Null) => vec![],
        Some(v) => parse_links(v)?,
    };
    rt.hooks.validate(&values)?;
    check_refs(tx, s, caller, rt, &values, &visibility, &owner, &h.id)?;
    let wctx = WriteCtx { state: s, caller, household: h, today: s.today(), before: None };
    rt.hooks.derive(tx, &wctx, &mut values)?;
    let new = NewRow { id: crate::util::new_id(), owner, visibility, created_utc: now.clone(), updated_utc: now, external_id, unknown };
    let rec = insert(tx, caller, h, rt, new, &values)?;
    for (r, rel) in &links {
        crate::interop::add_link_tx(tx, s, caller, rt, &rec, r, rel)?;
    }
    rt.hooks.write_extras(tx, &wctx, &rec, &extras, true)?;
    rt.hooks.after_write(tx, &wctx, &rec)?;
    Ok(Created::New(rec))
}

/// One row of an import (B §15).
pub struct ImportRow {
    /// The record type's name.
    pub rtype: String,
    /// Chosen by the importer (UUIDv7), so rows of one run can name each other.
    pub id: String,
    pub external_id: String,
    pub created_utc: String,
    pub updated_utc: String,
    /// The record as a create body: fields, `visibility`, `links`; unknown keys are kept.
    pub body: Map<String, Value>,
}

/// How many parents a type has above it, so an import writes parents before their children.
fn depth(s: &State, rt: &RecordType) -> usize {
    let mut n = 0;
    let mut p = rt.parent.as_ref();
    while let Some(up) = p.filter(|_| n < 16) {
        n += 1;
        p = s.app.record(up.rtype).and_then(|r| r.parent.as_ref());
    }
    n
}

/// Write an importer's rows (B §4, §15): every check a create makes, but signed `importer:<name>`,
/// with the source's times, and with references between rows of the same run in any order, cycles
/// included. One answer per row, in the order given. A row whose `external_id` this person already
/// imported answers `Existing`, unchanged, and references to it in this run name the existing row.
///
/// All or nothing: the caller must return the error from its transaction. `person` must be a person,
/// never a token; the rows are theirs.
pub fn import_rows(tx: &Transaction<'_>, s: &State, importer: &'static str, person: &Caller, slug: &str, rows: Vec<ImportRow>) -> ApiResult<Vec<Created>> {
    if !person.is_person() {
        return Err(ApiError::Forbidden);
    }
    let name_ok = (1..=40).contains(&importer.len()) && importer.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if !name_ok {
        return Err(ApiError::Validation("importer".into()));
    }
    let h = household_tx(tx, person, slug)?;
    if !h.role.writes() {
        return Err(ApiError::Forbidden);
    }
    let caller = Caller { kind: crate::auth::CallerKind::Importer(importer), ..person.clone() };
    // Rows of this run may name each other before they exist; the commit still checks them all.
    tx.execute_batch("PRAGMA defer_foreign_keys = ON")?;

    // First pass: identities. `ids` leads from the id a row was given to the one it has here.
    let mut ids: HashMap<String, String> = HashMap::new();
    let mut seen = HashSet::new();
    let mut out: Vec<Option<Created>> = vec![];
    let mut todo = vec![];
    for (i, mut row) in rows.into_iter().enumerate() {
        let rt = s.app.record(&row.rtype).ok_or(ApiError::Validation("record_type".into()))?;
        row.id = match uuid::Uuid::parse_str(&row.id) {
            Ok(u) if u.get_version_num() == 7 => u.to_string(),
            _ => return Err(ApiError::Validation("id".into())),
        };
        if !valid_external_id(&row.external_id) || !seen.insert((rt.name, row.external_id.clone())) {
            return Err(ApiError::Validation("external_id".into()));
        }
        let existing = by_external_id(tx, rt, &h.id, &caller.user_id, &row.external_id)?;
        let here = existing.as_ref().map(|r| r.id.clone()).unwrap_or_else(|| row.id.clone());
        if ids.insert(row.id.clone(), here).is_some() {
            return Err(ApiError::Validation("id".into()));
        }
        if existing.is_none() {
            todo.push((i, rt, row));
        }
        out.push(existing.map(Created::Existing));
    }

    // Second pass: write the new rows, parents first.
    todo.sort_by_key(|(_, rt, _)| depth(s, rt));
    let today = s.today();
    let wctx = WriteCtx { state: s, caller: &caller, household: &h, today, before: None };
    let mut written = vec![];
    for (i, rt, row) in todo {
        let utc = |v: &str, f: &str| crate::clock::normalize_utc(v).ok_or_else(|| ApiError::Validation(f.into()));
        let (created_utc, updated_utc) = (utc(&row.created_utc, "created_utc")?, utc(&row.updated_utc, "updated_utc")?);
        let (mut known, control, extras, unknown) = split_body(rt, row.body);
        if control.contains_key("external_id") {
            return Err(ApiError::Validation("external_id".into()));
        }
        for f in rt.fields.iter().filter(|f| matches!(f.kind, Kind::Ref(_))) {
            let here = known.get(f.name).and_then(Value::as_str).and_then(|id| ids.get(&id.to_ascii_lowercase()));
            if let Some(id) = here {
                known.insert(f.name.into(), json!(id));
            }
        }
        let (owner, visibility) = owner_and_visibility(tx, s, &caller, &h, rt, &known, &control)?;
        let mut values = new_values(rt, &known)?;
        let mut links = match control.get("links") {
            None | Some(Value::Null) => vec![],
            Some(v) => parse_links(v)?,
        };
        for (r, _) in &mut links {
            let here = parse_ref(r).filter(|(a, _, _)| *a == s.app.name).and_then(|(_, t, id)| Some(s.ref_of(t, ids.get(id)?)));
            if let Some(n) = here {
                *r = n;
            }
        }
        rt.hooks.validate(&values)?;
        rt.hooks.derive(tx, &wctx, &mut values)?;
        let new = NewRow { id: row.id, owner, visibility, created_utc, updated_utc, external_id: Some(row.external_id), unknown };
        let rec = insert(tx, &caller, &h, rt, new, &values)?;
        written.push((i, rt, rec, values, links, extras));
    }

    // Third pass: everything exists, so what the rows name can be checked, and hooks can look around.
    for (_, rt, rec, values, links, extras) in &written {
        check_refs(tx, s, &caller, rt, values, &rec.visibility, &rec.owner_user_id, &h.id)?;
        for (r, rel) in links {
            crate::interop::add_link_tx(tx, s, &caller, rt, rec, r, rel)?;
        }
        rt.hooks.write_extras(tx, &wctx, rec, extras, true)?;
        rt.hooks.after_write(tx, &wctx, rec)?;
    }
    for (i, rt, rec, ..) in written {
        out[i] = Some(Created::New(load(tx, rt, &rec.id)?.ok_or_else(|| ApiError::internal("record vanished"))?));
    }
    Ok(out.into_iter().flatten().collect())
}

fn json_to_sql(f: &Field, v: &Value) -> SqlValue {
    match (f.kind, v) {
        (_, Value::Null) => SqlValue::Null,
        (Kind::Bool, Value::Bool(b)) => SqlValue::Integer(*b as i64),
        (Kind::JsonList | Kind::JsonObject, v) => SqlValue::Text(v.to_string()),
        (_, Value::String(s)) => SqlValue::Text(s.clone()),
        (_, Value::Number(n)) => n.as_i64().map(SqlValue::Integer).unwrap_or_else(|| SqlValue::Real(n.as_f64().unwrap_or(0.0))),
        (_, Value::Bool(b)) => SqlValue::Integer(*b as i64),
        (_, other) => SqlValue::Text(other.to_string()),
    }
}

/// A UNIQUE or CHECK constraint the app's DDL enforces (one primary property, room names) is a
/// `409`; nothing is written.
fn constraint_conflict(e: rusqlite::Error) -> ApiError {
    match &e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => ApiError::Conflict,
        _ => ApiError::from(e),
    }
}

/// Bump a record's change number (and optionally its version) without other changes.
pub fn touch(tx: &Transaction<'_>, rt: &RecordType, id: &str) -> rusqlite::Result<i64> {
    let seq = next_change_seq(tx)?;
    tx.execute(&format!("UPDATE {} SET change_seq = ?2 WHERE id = ?1", rt.table), params![id, seq])?;
    Ok(seq)
}

fn record_removal(tx: &Transaction<'_>, s: &State, rt: &RecordType, rec: &Record, reason: &str) -> rusqlite::Result<()> {
    let seq = next_change_seq(tx)?;
    tx.execute(
        "INSERT INTO record_removals (change_seq, record_type, record_id, household_id, owner_user_id, was_visibility, reason, removed_utc)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![seq, rt.name, rec.id, rec.household_id, rec.owner_user_id, rec.visibility, reason, s.now()],
    )?;
    Ok(())
}

/// Child types of `rt`.
fn children<'a>(s: &'a State, rt: &RecordType) -> Vec<&'a RecordType> {
    s.app.records.iter().filter(|c| c.parent.as_ref().map(|p| p.rtype) == Some(rt.name)).collect()
}

fn child_ids(tx: &Transaction<'_>, crt: &RecordType, parent_id: &str, extra: &str) -> rusqlite::Result<Vec<String>> {
    let p = crt.parent.as_ref().expect("child");
    let mut st = tx.prepare(&format!("SELECT id FROM {} WHERE {} = ?1 {extra}", crt.table, p.field))?;
    let ids = st.query_map([parent_id], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
    Ok(ids)
}

/// Is a live `household` record of this app naming `rec` (placement column or link)?
fn referenced_by_household(tx: &Transaction<'_>, s: &State, rt: &RecordType, rec: &Record) -> rusqlite::Result<bool> {
    for other in &s.app.records {
        for f in &other.fields {
            if let Kind::Ref(t) = f.kind {
                if t != rt.name || f.masked || other.parent.as_ref().map(|p| p.field) == Some(f.name) {
                    continue;
                }
                let hit: Option<i64> = tx
                    .query_row(
                        &format!(
                            "SELECT 1 FROM {} WHERE {} = ?1 AND visibility = 'household' AND deleted_utc IS NULL LIMIT 1",
                            other.table, f.column
                        ),
                        [&rec.id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if hit.is_some() {
                    return Ok(true);
                }
            }
        }
    }
    let r = s.ref_of(rt.name, &rec.id);
    let mut st = tx.prepare("SELECT from_type, from_id FROM record_links WHERE to_ref = ?1")?;
    let froms = st.query_map([&r], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?.collect::<Result<Vec<_>, _>>()?;
    for (ft, fid) in froms {
        if let Some(frt) = s.app.record(&ft) {
            if let Some(fr) = load(tx, frt, &fid)? {
                if fr.visibility == "household" && fr.deleted_utc.is_none() && fr.id != rec.id {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Before widening to `household`: everything the record (and its children) names must be
/// `household` too.
fn refs_allow_widening(tx: &Transaction<'_>, s: &State, rt: &RecordType, rec: &Record) -> ApiResult<()> {
    for f in &rt.fields {
        let Kind::Ref(t) = f.kind else { continue };
        if f.masked || rt.parent.as_ref().map(|p| p.field) == Some(f.name) {
            continue;
        }
        if let Some(Value::String(id)) = rec.fields.get(f.name) {
            if let Some(trt) = s.app.record(t) {
                if let Some(target) = load(tx, trt, id)? {
                    if target.visibility != "household" && target.deleted_utc.is_none() {
                        return Err(unknown_ref());
                    }
                }
            }
        }
    }
    for (to_ref,) in crate::interop::link_targets(tx, rt.name, &rec.id)? {
        if let Some((a, t, id)) = parse_ref(&to_ref) {
            if a == s.app.name {
                if let Some(trt) = s.app.record(t) {
                    if let Some(target) = load(tx, trt, id)? {
                        if target.visibility != "household" && target.deleted_utc.is_none() {
                            return Err(unknown_ref());
                        }
                    }
                }
            }
        }
    }
    for crt in children(s, rt) {
        for cid in child_ids(tx, crt, &rec.id, "")? {
            if let Some(c) = load(tx, crt, &cid)? {
                refs_allow_widening(tx, s, crt, &c)?;
            }
        }
    }
    Ok(())
}

/// Set a record's visibility (and its children's), with removals when narrowed (B §7).
fn set_visibility(tx: &Transaction<'_>, s: &State, rt: &RecordType, rec: &Record, vis: &str) -> ApiResult<()> {
    if rec.visibility == vis {
        return Ok(());
    }
    let narrowing = vis == "private";
    if narrowing && referenced_by_household(tx, s, rt, rec)? {
        return Err(ApiError::Conflict);
    }
    if !narrowing {
        refs_allow_widening(tx, s, rt, rec)?;
    }
    let seq = next_change_seq(tx)?;
    tx.execute(
        &format!("UPDATE {} SET visibility = ?2, change_seq = ?3 WHERE id = ?1", rt.table),
        params![rec.id, vis, seq],
    )?;
    if narrowing {
        record_removal(tx, s, rt, rec, "narrowed")?;
    }
    touch_masked_referrers(tx, s, rt, rec)?;
    for crt in children(s, rt) {
        for cid in child_ids(tx, crt, &rec.id, "")? {
            if let Some(c) = load(tx, crt, &cid)? {
                set_visibility(tx, s, crt, &c, vis)?;
            }
        }
    }
    Ok(())
}

/// Apply a `PATCH` body to `rec` (the route and draft Approve both call this).
pub fn edit(
    tx: &Transaction<'_>,
    s: &State,
    caller: &Caller,
    h: &Household,
    rt: &RecordType,
    rec: &Record,
    body: Map<String, Value>,
    expected_version: i64,
) -> ApiResult<Record> {
    if !may_edit(s.app.edit_policy, caller, h.role, rec) {
        return Err(ApiError::Forbidden);
    }
    if rec.version != expected_version {
        return Err(ApiError::Conflict);
    }
    // Server-managed fields may be echoed back unchanged (a client sending the whole record), but
    // never changed.
    for (k, cur) in [
        ("id", Some(rec.id.as_str())),
        ("owner_user_id", Some(rec.owner_user_id.as_str())),
        ("household_id", Some(rec.household_id.as_str())),
        ("created_utc", Some(rec.created_utc.as_str())),
        ("created_by", Some(rec.created_by.as_str())),
    ] {
        if let Some(v) = body.get(k) {
            if v.as_str() != cur {
                return Err(ApiError::Validation(format!("{k} can't be changed")));
            }
        }
    }
    let (mut known, control, extras, unknown) = split_body(rt, body);
    // A masked reference the caller can't follow stays as it is: sent back as the mask it is left
    // alone, and anything else is refused.
    for f in rt.fields.iter().filter(|f| f.masked && rec.str(f.name).is_some()) {
        if known.get(f.name) == Some(&mask()) {
            known.remove(f.name);
        } else if known.contains_key(f.name) && is_masked(tx, s, caller, f, rec)? {
            return Err(ApiError::Validation(f.name.into()));
        }
    }
    if control.contains_key("external_id") {
        return Err(ApiError::Validation("external_id can't be changed".into()));
    }
    let new_vis = match control.get("visibility") {
        None => None,
        Some(Value::String(v)) if rt.refuses_visibility(v) => return Err(ApiError::Validation("visibility".into())),
        Some(Value::String(v)) if v == "private" || v == "household" => {
            if v != &rec.visibility {
                if rt.parent.is_some() {
                    return Err(ApiError::Validation("visibility can't be changed".into()));
                }
                if rec.owner_user_id != caller.user_id {
                    return Err(ApiError::Forbidden);
                }
                if !caller.allows_visibility(v) {
                    return Err(ApiError::Validation("visibility".into()));
                }
                Some(v.clone())
            } else {
                None
            }
        }
        _ => return Err(ApiError::Validation("visibility".into())),
    };
    let mut values = rec.fields.clone();
    for (k, v) in &known {
        let f = rt.field(k).expect("known");
        if f.derived {
            return Err(ApiError::Validation(format!("{k} can't be changed")));
        }
        if rt.parent.as_ref().map(|p| p.field) == Some(k.as_str()) && v.as_str() != rec.str(k) {
            return Err(ApiError::Validation(format!("{k} can't be changed")));
        }
        check_value(f, v)?;
        values.insert(k.clone(), canonical(f, v.clone()));
    }
    let links = match control.get("links") {
        None => None,
        Some(v) => Some(parse_links(v)?),
    };
    rt.hooks.validate(&values)?;
    let vis_after = new_vis.clone().unwrap_or_else(|| rec.visibility.clone());
    // Only references that changed are checked, against the record's audience after the edit.
    let mut changed_refs = Map::new();
    for (k, v) in &known {
        if matches!(rt.field(k).map(|f| f.kind), Some(Kind::Ref(_))) && Some(v) != rec.fields.get(k) {
            changed_refs.insert(k.clone(), values.get(k).cloned().unwrap_or(Value::Null));
        }
    }
    check_refs(tx, s, caller, rt, &changed_refs, &vis_after, &rec.owner_user_id, &h.id)?;
    let wctx = WriteCtx { state: s, caller, household: h, today: s.today(), before: Some(rec) };
    rt.hooks.derive(tx, &wctx, &mut values)?;
    let mut ext = rec.extensions.clone();
    for (k, v) in unknown {
        ext.insert(k, v);
    }
    if let Some(v) = &new_vis {
        // Narrowing first so the record's own number comes after its removal's peers.
        set_visibility(tx, s, rt, rec, v)?;
    }
    let seq = next_change_seq(tx)?;
    let mut sets = vec![
        "version = version + 1".to_string(),
        "change_seq = ?2".to_string(),
        "updated_utc = ?3".to_string(),
        "updated_by = ?4".to_string(),
        "extensions_json = ?5".to_string(),
    ];
    let mut vals: Vec<SqlValue> = vec![
        SqlValue::Text(rec.id.clone()),
        SqlValue::Integer(seq),
        SqlValue::Text(s.now()),
        SqlValue::Text(caller.provenance()),
        SqlValue::Text(Value::Object(ext).to_string()),
    ];
    for f in &rt.fields {
        let v = values.get(f.name).cloned().unwrap_or(Value::Null);
        vals.push(json_to_sql(f, &v));
        sets.push(format!("{} = ?{}", f.column, vals.len()));
    }
    let n = tx
        .execute(
            &format!("UPDATE {} SET {} WHERE id = ?1 AND version = {}", rt.table, sets.join(", "), rec.version),
            params_from_iter(vals),
        )
        .map_err(constraint_conflict)?;
    if n != 1 {
        return Err(ApiError::Conflict);
    }
    let updated = load(tx, rt, &rec.id)?.ok_or(ApiError::NotFound)?;
    if let Some(l) = links {
        crate::interop::replace_links_tx(tx, s, caller, rt, &updated, &l)?;
    }
    rt.hooks.write_extras(tx, &wctx, &updated, &extras, false)?;
    rt.hooks.after_write(tx, &wctx, &updated)?;
    Ok(updated)
}

/// Soft delete; children deleted with it share its `deleted_utc` so restore brings them back.
pub fn soft_delete(tx: &Transaction<'_>, s: &State, caller: &Caller, h: &Household, rt: &RecordType, rec: &Record) -> ApiResult<()> {
    if !may_delete(s.app.edit_policy, caller, h.role, rec) {
        return Err(ApiError::Forbidden);
    }
    let now = s.now();
    soft_delete_inner(tx, s, rt, rec, &now, &caller.provenance())?;
    let wctx = WriteCtx { state: s, caller, household: h, today: s.today(), before: Some(rec) };
    if let Some(r) = load(tx, rt, &rec.id)? {
        rt.hooks.after_write(tx, &wctx, &r)?;
    }
    Ok(())
}

fn soft_delete_inner(tx: &Transaction<'_>, s: &State, rt: &RecordType, rec: &Record, now: &str, by: &str) -> ApiResult<()> {
    let seq = next_change_seq(tx)?;
    tx.execute(
        &format!("UPDATE {} SET deleted_utc = ?2, change_seq = ?3, updated_by = ?4 WHERE id = ?1 AND deleted_utc IS NULL", rt.table),
        params![rec.id, now, seq, by],
    )?;
    for crt in children(s, rt) {
        for cid in child_ids(tx, crt, &rec.id, "AND deleted_utc IS NULL")? {
            if let Some(c) = load(tx, crt, &cid)? {
                soft_delete_inner(tx, s, crt, &c, now, by)?;
            }
        }
    }
    Ok(())
}

pub fn restore(tx: &Transaction<'_>, s: &State, caller: &Caller, h: &Household, rt: &RecordType, rec: &Record) -> ApiResult<Record> {
    if !may_delete(s.app.edit_policy, caller, h.role, rec) {
        return Err(ApiError::Forbidden);
    }
    let Some(when) = rec.deleted_utc.clone() else { return Ok(rec.clone()) };
    if let Some(p) = &rt.parent {
        // A child of a deleted parent comes back with its parent.
        if let Some(prt) = s.app.record(p.rtype) {
            if let Some(pid) = rec.str(p.field) {
                if load(tx, prt, pid)?.map(|pr| pr.deleted_utc.is_some()).unwrap_or(true) {
                    return Err(ApiError::Conflict);
                }
            }
        }
    }
    let wctx = WriteCtx { state: s, caller, household: h, today: s.today(), before: Some(rec) };
    restore_inner(tx, &wctx, rt, rec, &when)?;
    let r = load(tx, rt, &rec.id)?.ok_or(ApiError::NotFound)?;
    rt.hooks.after_write(tx, &wctx, &r)?;
    Ok(r)
}

fn restore_inner(tx: &Transaction<'_>, ctx: &WriteCtx<'_>, rt: &RecordType, rec: &Record, when: &str) -> ApiResult<()> {
    let own = WriteCtx { state: ctx.state, caller: ctx.caller, household: ctx.household, today: ctx.today.clone(), before: Some(rec) };
    rt.hooks.before_restore(tx, &own, rec)?;
    if let Some(e) = &rec.external_id {
        let taken: Option<i64> = tx
            .query_row(
                &format!(
                    "SELECT 1 FROM {t} WHERE household_id = ?1 AND external_id = ?2 AND deleted_utc IS NULL AND id <> ?3
                       AND creator_user_id = (SELECT creator_user_id FROM {t} WHERE id = ?3)",
                    t = rt.table
                ),
                params![rec.household_id, e, rec.id],
                |r| r.get(0),
            )
            .optional()?;
        if taken.is_some() {
            return Err(ApiError::Conflict);
        }
    }
    let seq = next_change_seq(tx)?;
    tx.execute(
        &format!("UPDATE {} SET deleted_utc = NULL, change_seq = ?2, updated_by = ?3 WHERE id = ?1", rt.table),
        params![rec.id, seq, ctx.caller.provenance()],
    )
    .map_err(constraint_conflict)?;
    for crt in children(ctx.state, rt) {
        let extra = format!("AND deleted_utc = '{}'", when.replace('\'', ""));
        for cid in child_ids(tx, crt, &rec.id, &extra)? {
            if let Some(c) = load(tx, crt, &cid)? {
                restore_inner(tx, ctx, crt, &c, when)?;
            }
        }
    }
    Ok(())
}

/// Hard delete (B §4): record owner only; children go too; each records a removal.
pub fn hard_delete(tx: &Transaction<'_>, s: &State, caller: &Caller, h: &Household, rt: &RecordType, rec: &Record) -> ApiResult<()> {
    if rec.owner_user_id != caller.user_id || !h.role.writes() {
        return Err(ApiError::Forbidden);
    }
    hard_delete_inner(tx, s, rt, rec)
}

fn hard_delete_inner(tx: &Transaction<'_>, s: &State, rt: &RecordType, rec: &Record) -> ApiResult<()> {
    for crt in children(s, rt) {
        for cid in child_ids(tx, crt, &rec.id, "")? {
            if let Some(c) = load(tx, crt, &cid)? {
                hard_delete_inner(tx, s, crt, &c)?;
            }
        }
    }
    // Placement references to it are cleared, each taking a change number.
    for other in &s.app.records {
        for f in &other.fields {
            if let Kind::Ref(t) = f.kind {
                if t == rt.name && other.parent.as_ref().map(|p| p.field) != Some(f.name) {
                    let mut st = tx.prepare(&format!("SELECT id FROM {} WHERE {} = ?1", other.table, f.column))?;
                    let ids = st.query_map([&rec.id], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
                    for oid in ids {
                        let seq = next_change_seq(tx)?;
                        tx.execute(
                            &format!("UPDATE {} SET {} = NULL, change_seq = ?2 WHERE id = ?1", other.table, f.column),
                            params![oid, seq],
                        )?;
                    }
                }
            }
        }
    }
    tx.execute("DELETE FROM record_links WHERE from_type = ?1 AND from_id = ?2", params![rt.name, rec.id])?;
    tx.execute("DELETE FROM record_links WHERE to_ref = ?1", [s.ref_of(rt.name, &rec.id)])?;
    rt.hooks.after_hard_delete(tx, s, rec)?;
    tx.execute(&format!("DELETE FROM {} WHERE id = ?1", rt.table), [&rec.id])?;
    record_removal(tx, s, rt, rec, "hard_delete")?;
    Ok(())
}

/// Query keys every list takes; never handed to an app's `list_filter`.
const LIST_PARAMS: &[&str] = &["limit", "cursor", "include_archived", "deleted"];

// ---- Routes ----

pub fn register(t: &mut RouteTable) {
    let types: Vec<(&'static str, &'static str, [bool; 3])> =
        t.state().app.records.iter().map(|r| (r.name, r.plural, [Write::Create, Write::Edit, Write::Delete].map(|w| r.offers(w)))).collect();
    for (name, plural, [create, edit, delete]) in types {
        let base = format!("/households/{{slug}}/{plural}");
        let one = format!("{base}/{{id}}");
        t.add(Method::GET, &base, Access::Token(Scope::Read), move |s, e, p, q| list_route(s, e, p, q, name));
        if create {
            t.add(Method::POST, &base, Access::Token(Scope::Write), move |s, e, p, b| create_route(s, e, p, b, name));
        }
        t.add(Method::GET, &one, Access::Token(Scope::Read), move |s, e, p| get_route(s, e, p, name));
        if edit {
            t.add(Method::PATCH, &one, Access::Token(Scope::Write), move |s, e, p, b| patch_route(s, e, p, b, name));
        }
        if delete {
            t.add(Method::DELETE, &one, Access::Token(Scope::Write), move |s, e, p, q| delete_route(s, e, p, q, name));
            t.add(Method::POST, &format!("{one}/restore"), Access::Token(Scope::Write), move |s, e, p| restore_route(s, e, p, name));
        }
    }
    t.add(Method::GET, "/households/{slug}/search", Access::Token(Scope::Read), search_route);
    t.add(Method::GET, "/records/{ref}", Access::Token(Scope::Read), get_by_ref_route);
}

fn rt_of<'a>(s: &'a State, name: &str) -> &'a RecordType {
    s.app.record(name).expect("registered type")
}

/// The list cursor: base64url of `<sort value>|<id>`.
/// A list cursor carries the sort value with its SQLite type: the keyset comparison must compare
/// like with like, or an integer column (`position`) never matches a text cursor and paging stops.
fn encode_list_cursor(v: &SqlValue, id: &str) -> String {
    let v = match v {
        SqlValue::Integer(i) => format!("i:{i}"),
        SqlValue::Real(f) => format!("r:{f}"),
        SqlValue::Text(t) => format!("t:{t}"),
        _ => "t:".to_string(),
    };
    crate::util::b64url(format!("{v}|{id}").as_bytes())
}

fn decode_list_cursor(c: &str) -> Option<(SqlValue, String)> {
    let raw = String::from_utf8(crate::util::b64url_decode(c)?).ok()?;
    let (v, id) = raw.rsplit_once('|')?;
    uuid::Uuid::parse_str(id).ok()?;
    let v = match v.split_at_checked(2)? {
        ("i:", n) => SqlValue::Integer(n.parse().ok()?),
        ("r:", n) => SqlValue::Real(n.parse().ok().filter(|f: &f64| f.is_finite())?),
        ("t:", t) => SqlValue::Text(t.to_string()),
        _ => return None,
    };
    Some((v, id.to_string()))
}

type Q = Query<std::collections::HashMap<String, String>>;

async fn list_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(slug): Path<String>, Query(q): Q, name: &'static str) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let limit = crate::util::parse_limit(q.get("limit").map(String::as_str), 1, 200, 200).ok_or(ApiError::BadRequest(bad::LIMIT))?;
    let cursor = match q.get("cursor") {
        None => None,
        Some(c) => Some(decode_list_cursor(c).ok_or(ApiError::BadRequest(bad::CURSOR))?),
    };
    let st = s.clone();
    let v = s
        .db
        .read(move |tx| -> ApiResult<Value> {
            let rt = rt_of(&st, name);
            let h = household_tx(tx, &caller, &slug)?;
            let (vis, mut p) = visible_sql(&caller);
            let deleted_only = q.get("deleted").map(String::as_str) == Some("only");
            let mut wh = vec![format!("r.household_id = ?"), vis];
            p.insert(0, SqlValue::Text(h.id.clone()));
            if deleted_only {
                // The trash: what the caller may restore.
                wh.push("r.deleted_utc IS NOT NULL".into());
                if h.role != Role::Owner || st.app.edit_policy == EditPolicy::OwnerOnly {
                    wh.push("r.owner_user_id = ?".into());
                    p.push(SqlValue::Text(caller.user_id.clone()));
                }
                if !h.role.writes() {
                    wh.push("0".into());
                }
            } else {
                wh.push("r.deleted_utc IS NULL".into());
            }
            if let Some(a) = rt.archived_field {
                if q.get("include_archived").map(String::as_str) != Some("true") {
                    wh.push(format!("r.{a} = 0"));
                }
            }
            for f in &rt.filters {
                if let Some(val) = q.get(*f) {
                    let field = rt.field(f).ok_or(ApiError::BadRequest(bad::BODY))?;
                    let sv = match field.kind {
                        Kind::Bool => SqlValue::Integer((val == "true") as i64),
                        Kind::Int { .. } => SqlValue::Integer(val.parse().map_err(|_| ApiError::Validation((*f).into()))?),
                        Kind::Ref(_) => SqlValue::Text(val.to_ascii_lowercase()),
                        _ => SqlValue::Text(val.clone()),
                    };
                    wh.push(format!("r.{} = ?", field.column));
                    p.push(sv);
                    // Asking which records name a hidden one matches nothing, as for one that isn't there.
                    if let (true, Kind::Ref(t)) = (field.masked, field.kind) {
                        if target_hidden(tx, &st, &caller, t, &val.to_ascii_lowercase())? {
                            wh.push("0".into());
                        }
                    }
                }
            }
            for (k, v) in q.iter() {
                if rt.filters.contains(&k.as_str()) || LIST_PARAMS.contains(&k.as_str()) {
                    continue;
                }
                if let Some(r) = rt.hooks.list_filter_for(&st, &caller, k, v) {
                    let (cond, ps) = r?;
                    wh.push(cond);
                    p.extend(ps);
                }
            }
            let ord = rt.order.column;
            let (cmp, dir) = if rt.order.desc { ("<", "DESC") } else { (">", "ASC") };
            if let Some((cv, cid)) = &cursor {
                wh.push(format!("(COALESCE(r.{ord}, '') {cmp} ? OR (COALESCE(r.{ord}, '') = ? AND r.id {cmp} ?))"));
                p.push(cv.clone());
                p.push(cv.clone());
                p.push(SqlValue::Text(cid.clone()));
            }
            let cols = rt.select_cols().split(", ").map(|c| format!("r.{c}")).collect::<Vec<_>>().join(", ");
            let sql = format!(
                "SELECT {cols}, COALESCE(r.{ord}, '') FROM {} r WHERE {} ORDER BY COALESCE(r.{ord}, '') {dir}, r.id {dir} LIMIT {}",
                rt.table,
                wh.join(" AND "),
                limit + 1
            );
            let mut stmt = tx.prepare(&sql)?;
            let ncol = COMMON_COLUMNS.len() + rt.fields.len();
            let rows = stmt
                .query_map(params_from_iter(p), |r| Ok((row_to_record(rt, r)?, r.get::<_, SqlValue>(ncol)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let more = rows.len() as i64 > limit;
            let mut out = vec![];
            let mut next = None;
            for (i, (rec, sortv)) in rows.into_iter().enumerate() {
                if i as i64 == limit {
                    break;
                }
                next = Some(encode_list_cursor(&sortv, &rec.id));
                out.push(to_json(tx, &st, &caller, rt, &rec, &h.slug)?);
            }
            let mut m = Map::new();
            m.insert(rt.list_key(), Value::Array(out));
            m.insert("next_cursor".into(), if more { json!(next) } else { Value::Null });
            Ok(Value::Object(m))
        })
        .await?;
    Ok(Json(v).into_response())
}

/// Load a record by id in a household the caller uses; hidden equals missing.
pub fn visible_in(tx: &Transaction<'_>, caller: &Caller, h: &Household, rt: &RecordType, id: &str) -> ApiResult<Record> {
    if uuid::Uuid::parse_str(id).is_err() {
        return Err(ApiError::NotFound);
    }
    let rec = load(tx, rt, &id.to_ascii_lowercase())?.ok_or(ApiError::NotFound)?;
    if rec.household_id != h.id || !can_see(tx, caller, &rec)? {
        return Err(ApiError::NotFound);
    }
    Ok(rec)
}

async fn create_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(slug): Path<String>, body: Bytes, name: &'static str) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let st = s.clone();
    let (status, v) = s
        .db
        .write(move |tx| -> ApiResult<(StatusCode, Value)> {
            let rt = rt_of(&st, name);
            let h = household_tx(tx, &caller, &slug)?;
            match create(tx, &st, &caller, &h, rt, b)? {
                Created::New(r) => Ok((StatusCode::CREATED, to_json(tx, &st, &caller, rt, &r, &h.slug)?)),
                Created::Existing(r) => Ok((StatusCode::OK, to_json(tx, &st, &caller, rt, &r, &h.slug)?)),
            }
        })
        .await?;
    Ok((status, Json(v)).into_response())
}

async fn get_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path((slug, id)): Path<(String, String)>, name: &'static str) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let st = s.clone();
    let v = s
        .db
        .read(move |tx| -> ApiResult<Value> {
            let rt = rt_of(&st, name);
            let h = household_tx(tx, &caller, &slug)?;
            let rec = visible_in(tx, &caller, &h, rt, &id)?;
            Ok(to_json(tx, &st, &caller, rt, &rec, &h.slug)?)
        })
        .await?;
    Ok(Json(v).into_response())
}

/// `expected_version` from the body, else `If-Match: "<version>"`.
pub fn expected_version(ctx: &Ctx, b: &Map<String, Value>) -> ApiResult<i64> {
    if let Some(v) = b.get("expected_version") {
        return v.as_i64().ok_or(ApiError::Validation("expected_version".into()));
    }
    if let Some(h) = ctx.headers.get("if-match").and_then(|v| v.to_str().ok()) {
        return h.trim().trim_matches('"').parse().map_err(|_| ApiError::Validation("expected_version".into()));
    }
    Err(ApiError::Validation("expected_version".into()))
}

async fn patch_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path((slug, id)): Path<(String, String)>, body: Bytes, name: &'static str) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let ev = expected_version(&ctx, &b)?;
    let st = s.clone();
    let v = s
        .db
        .write(move |tx| -> ApiResult<Value> {
            let rt = rt_of(&st, name);
            let h = household_tx(tx, &caller, &slug)?;
            let rec = visible_in(tx, &caller, &h, rt, &id)?;
            let r = edit(tx, &st, &caller, &h, rt, &rec, b, ev)?;
            Ok(to_json(tx, &st, &caller, rt, &r, &h.slug)?)
        })
        .await?;
    Ok(Json(v).into_response())
}

async fn delete_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path((slug, id)): Path<(String, String)>, Query(q): Q, name: &'static str) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let hard = match q.get("hard").map(String::as_str) {
        None | Some("false") => false,
        Some("true") => true,
        _ => return Err(ApiError::Validation("hard".into())),
    };
    if hard && (caller.is_agent() || caller.kind == crate::auth::CallerKind::Mcp) {
        // Hard deletion is never available to agents (TS §9 invariant 4).
        return Err(ApiError::Forbidden);
    }
    let st = s.clone();
    s.db
        .write(move |tx| -> ApiResult<()> {
            let rt = rt_of(&st, name);
            let h = household_tx(tx, &caller, &slug)?;
            if uuid::Uuid::parse_str(&id).is_err() {
                return Err(ApiError::NotFound);
            }
            let rec = load(tx, rt, &id.to_ascii_lowercase())?.ok_or(ApiError::NotFound)?;
            if rec.household_id != h.id {
                return Err(ApiError::NotFound);
            }
            if hard {
                // A soft-deleted record can still be hard-deleted by its owner.
                if !can_see_ignoring_delete(tx, &caller, &rec)? {
                    return Err(ApiError::NotFound);
                }
                hard_delete(tx, &st, &caller, &h, rt, &rec)
            } else {
                if !can_see(tx, &caller, &rec)? {
                    return Err(ApiError::NotFound);
                }
                soft_delete(tx, &st, &caller, &h, rt, &rec)
            }
        })
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn restore_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path((slug, id)): Path<(String, String)>, name: &'static str) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let st = s.clone();
    let v = s
        .db
        .write(move |tx| -> ApiResult<Value> {
            let rt = rt_of(&st, name);
            let h = household_tx(tx, &caller, &slug)?;
            if uuid::Uuid::parse_str(&id).is_err() {
                return Err(ApiError::NotFound);
            }
            let rec = load(tx, rt, &id.to_ascii_lowercase())?.ok_or(ApiError::NotFound)?;
            if rec.household_id != h.id || !can_see_ignoring_delete(tx, &caller, &rec)? {
                return Err(ApiError::NotFound);
            }
            // A deleted record is in the trash only of those who may restore it; to anyone else
            // it is missing (rule 1).
            if rec.deleted_utc.is_some() && !may_delete(st.app.edit_policy, &caller, h.role, &rec) {
                return Err(ApiError::NotFound);
            }
            let r = restore(tx, &st, &caller, &h, rt, &rec)?;
            Ok(to_json(tx, &st, &caller, rt, &r, &h.slug)?)
        })
        .await?;
    Ok(Json(v).into_response())
}

/// `GET /records/{ref}`: a full record by ref (MCP `get`).
async fn get_by_ref_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(r): Path<String>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let st = s.clone();
    let v = s
        .db
        .read(move |tx| -> ApiResult<Value> {
            let (rt, rec) = resolve_ref(tx, &st, &caller, &r)?.ok_or(ApiError::NotFound)?;
            let slug = crate::accounts::slug_of(tx, &rec.household_id)?;
            Ok(to_json(tx, &st, &caller, rt, &rec, &slug)?)
        })
        .await?;
    Ok(Json(v).into_response())
}

/// `GET /households/{slug}/search?q=&type=&limit=`: cards of visible records whose text matches.
async fn search_route(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, Path(slug): Path<String>, Query(q): Q) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let text = q.get("q").map(|t| t.trim().to_lowercase()).unwrap_or_default();
    if text.is_empty() || text.len() > 200 {
        return Err(ApiError::Validation("q".into()));
    }
    let limit = crate::util::parse_limit(q.get("limit").map(String::as_str), 1, 200, 50).ok_or(ApiError::BadRequest(bad::LIMIT))? as usize;
    let only = q.get("type").cloned();
    let st = s.clone();
    let v = s
        .db
        .read(move |tx| -> ApiResult<Value> {
            let h = household_tx(tx, &caller, &slug)?;
            let words: Vec<&str> = text.split_whitespace().collect();
            let mut out = vec![];
            for rt in &st.app.records {
                if only.as_deref().is_some_and(|t| t != rt.name) {
                    continue;
                }
                let (vis, mut p) = visible_sql(&caller);
                p.insert(0, SqlValue::Text(h.id.clone()));
                let cols = rt.select_cols().split(", ").map(|c| format!("r.{c}")).collect::<Vec<_>>().join(", ");
                let sql = format!(
                    "SELECT {cols} FROM {} r WHERE r.household_id = ? AND {vis} AND r.deleted_utc IS NULL ORDER BY r.updated_utc DESC",
                    rt.table
                );
                let mut stmt = tx.prepare(&sql)?;
                let recs = stmt.query_map(params_from_iter(p), |r| row_to_record(rt, r))?;
                for rec in recs {
                    let rec = rec?;
                    let hay = rt.hooks.search_text(rt, &*as_seen_by(tx, &st, &caller, rt, &rec)?).to_lowercase();
                    if words.iter().all(|w| hay.contains(w)) {
                        out.push((rec.updated_utc.clone(), crate::interop::card_json(tx, &st, &caller, rt, &rec, &h.slug)?));
                        if out.len() >= 1000 {
                            break;
                        }
                    }
                }
            }
            out.sort_by(|a, b| b.0.cmp(&a.0));
            let cards: Vec<Value> = out.into_iter().take(limit).map(|x| x.1).collect();
            Ok(json!({"results": cards}))
        })
        .await?;
    Ok(Json(v).into_response())
}

impl State {
    /// Today in the home time zone, `YYYY-MM-DD`.
    pub fn today(&self) -> String {
        let now = self.clock.now();
        let local = crate::jobs::to_home_zone(&self.cfg.timezone, now);
        format!("{:04}-{:02}-{:02}", local.year(), u8::from(local.month()), local.day())
    }
}

/// Startup check: every registered table has the common columns and every field's column.
pub fn check_tables(tx: &Transaction<'_>, records: &[RecordType]) -> Result<(), String> {
    for rt in records {
        let mut st = tx.prepare(&format!("PRAGMA table_info({})", rt.table)).map_err(|e| e.to_string())?;
        let cols: HashSet<String> =
            st.query_map([], |r| r.get::<_, String>(1)).map_err(|e| e.to_string())?.collect::<Result<_, _>>().map_err(|e| e.to_string())?;
        for c in COMMON_COLUMNS.iter().copied().chain(rt.fields.iter().map(|f| f.column)) {
            if !cols.contains(c) {
                return Err(format!("table {} has no column {c}", rt.table));
            }
        }
        if let Some(f) = rt.fields.iter().find(|f| f.masked) {
            if !matches!(f.kind, Kind::Ref(_)) || rt.parent.as_ref().map(|p| p.field) == Some(f.name) {
                return Err(format!("{}: {} can't be masked", rt.name, f.name));
            }
        }
        if let Some(f) = rt.fields.iter().find(|f| f.max_json != JSON_FIELD) {
            if !matches!(f.kind, Kind::JsonList | Kind::JsonObject) || f.max_json > JSON_FIELD_MAX {
                return Err(format!("{}: {} can't hold {} bytes of JSON", rt.name, f.name, f.max_json));
            }
        }
        if rt.private_by_default || rt.always_private {
            if rt.always_shared {
                return Err(format!("{} can't be both always shared and private", rt.name));
            }
            if rt.parent.is_some() {
                return Err(format!("{}: a child takes its parent's visibility", rt.name));
            }
        }
        if let Some(p) = &rt.parent {
            if !records.iter().any(|r| r.name == p.rtype) {
                return Err(format!("{}: parent type {} is not registered", rt.name, p.rtype));
            }
        }
    }
    Ok(())
}
