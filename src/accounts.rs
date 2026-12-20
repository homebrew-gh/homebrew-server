//! People, households and invitations (B §5; TS §8 "Signing in", mechanism 4).

use axum::body::Bytes;
use axum::extract::{Path, State as AxState};
use axum::http::{header, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};

use crate::auth::{self, Caller, CallerKind};
use crate::db::DbError;
use crate::error::{ApiError, ApiResult};
use crate::routes::{json_object, Access, Ctx, RouteTable, Scope};
use crate::server::State;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Owner,
    Contributor,
    Reader,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "owner" => Some(Role::Owner),
            "contributor" => Some(Role::Contributor),
            "reader" => Some(Role::Reader),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Contributor => "contributor",
            Role::Reader => "reader",
        }
    }
    pub fn writes(&self) -> bool {
        !matches!(self, Role::Reader)
    }
}

/// A household the caller may use, with their role in it.
#[derive(Debug, Clone)]
pub struct Household {
    pub id: String,
    pub slug: String,
    pub title: String,
    pub role: Role,
}

/// The household at `slug` if the caller is a member and their token allows it; otherwise the
/// same `404` a missing one gets.
pub fn household_tx(tx: &Transaction<'_>, caller: &Caller, slug: &str) -> ApiResult<Household> {
    let row = tx
        .query_row(
            "SELECT h.id, h.slug, h.title, m.role FROM households h
             JOIN household_members m ON m.household_id = h.id AND m.user_id = ?2
             WHERE h.slug = ?1",
            params![slug, caller.user_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)),
        )
        .optional()?;
    let (id, slug, title, role) = row.ok_or(ApiError::NotFound)?;
    if !caller.allows_household(&id) {
        return Err(ApiError::NotFound);
    }
    Ok(Household { id, slug, title, role: Role::parse(&role).ok_or(ApiError::NotFound)? })
}

/// The caller's role in a household by id, respecting the token's household limit.
pub fn role_in(tx: &Transaction<'_>, caller: &Caller, household_id: &str) -> rusqlite::Result<Option<Role>> {
    if !caller.allows_household(household_id) {
        return Ok(None);
    }
    let r: Option<String> = tx
        .query_row(
            "SELECT role FROM household_members WHERE household_id = ?1 AND user_id = ?2",
            params![household_id, caller.user_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(r.and_then(|s| Role::parse(&s)))
}

pub fn slug_of(tx: &Transaction<'_>, household_id: &str) -> rusqlite::Result<String> {
    tx.query_row("SELECT slug FROM households WHERE id = ?1", [household_id], |r| r.get(0))
}

pub fn valid_username(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' || b == b'.')
}

pub fn valid_slug(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && s.as_bytes()[0] != b'-'
}

pub fn normalize_email(s: &str) -> Option<String> {
    let e = s.trim().to_ascii_lowercase();
    let at = e.find('@')?;
    (at > 0 && at < e.len() - 1 && e.len() <= 254 && !e.chars().any(char::is_whitespace)).then_some(e)
}

/// Create a household with `owner` as its first owner.
pub fn create_household(tx: &Transaction<'_>, now: &str, slug: &str, title: &str, owner: &str) -> rusqlite::Result<String> {
    let id = crate::util::new_id();
    tx.execute(
        "INSERT INTO households (id, slug, title, created_utc) VALUES (?1, ?2, ?3, ?4)",
        params![id, slug, title, now],
    )?;
    tx.execute(
        "INSERT INTO household_members (household_id, user_id, role, joined_utc) VALUES (?1, ?2, 'owner', ?3)",
        params![id, owner, now],
    )?;
    Ok(id)
}

pub fn register(t: &mut RouteTable) {
    t.add(Method::GET, "/households", Access::Token(Scope::Read), list_households);
    t.add(Method::POST, "/households", Access::Session, create_household_route);
    t.add(Method::GET, "/households/{slug}/members", Access::Token(Scope::Read), list_members);
    t.add(Method::PATCH, "/households/{slug}/members/{user_id}", Access::Session, change_member);
    t.add(Method::DELETE, "/households/{slug}/members/{user_id}", Access::Session, remove_member);
    t.add(Method::GET, "/households/{slug}/invitations", Access::Session, list_invitations);
    t.add(Method::POST, "/households/{slug}/invitations", Access::Session, create_invitation);
    t.add(Method::DELETE, "/households/{slug}/invitations/{id}", Access::Session, revoke_invitation);
    t.add(Method::POST, "/invitations/accept", Access::PublicCookieWrite, accept_invitation);
    t.add(Method::GET, "/households/{slug}/preferences", Access::Token(Scope::Read), get_preferences);
    t.add(Method::PUT, "/households/{slug}/preferences", Access::Session, put_preferences);
}

async fn list_households(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let rows = s
        .db
        .read(move |tx| -> Result<Vec<Value>, DbError> {
            let mut st = tx.prepare(
                "SELECT h.id, h.slug, h.title, m.role FROM households h
                 JOIN household_members m ON m.household_id = h.id WHERE m.user_id = ?1 ORDER BY h.slug",
            )?;
            let rows = st.query_map([&caller.user_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?))
            })?;
            let mut out = vec![];
            for row in rows {
                let (id, slug, title, role) = row?;
                if caller.allows_household(&id) {
                    out.push(json!({"slug": slug, "title": title, "role": role}));
                }
            }
            Ok(out)
        })
        .await?;
    Ok(Json(json!({ "households": rows })).into_response())
}

async fn create_household_route(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    body: Bytes,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let slug = b.get("slug").and_then(Value::as_str).unwrap_or("").to_string();
    let title = b.get("title").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if !valid_slug(&slug) {
        return Err(ApiError::Validation("slug".into()));
    }
    if title.is_empty() || title.chars().count() > 200 {
        return Err(ApiError::Validation("title".into()));
    }
    let now = s.now();
    let (sl, ti) = (slug.clone(), title.clone());
    s.db
        .write(move |tx| -> ApiResult<()> {
            let taken: bool = tx.query_row("SELECT 1 FROM households WHERE slug = ?1", [&sl], |_| Ok(true)).optional()?.unwrap_or(false);
            if taken {
                return Err(ApiError::Conflict);
            }
            create_household(tx, &now, &sl, &ti, &caller.user_id)?;
            Ok(())
        })
        .await?;
    Ok((StatusCode::CREATED, Json(json!({"slug": slug, "title": title, "role": "owner"}))).into_response())
}

async fn list_members(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path(slug): Path<String>,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let rows = s
        .db
        .read(move |tx| -> ApiResult<Vec<Value>> {
            let h = household_tx(tx, &caller, &slug)?;
            let mut st = tx.prepare(
                "SELECT u.id, u.username, u.display_name, m.role FROM household_members m JOIN users u ON u.id = m.user_id
                 WHERE m.household_id = ?1 ORDER BY u.username",
            )?;
            let rows = st
                .query_map([&h.id], |r| {
                    Ok(json!({"user_id": r.get::<_, String>(0)?, "username": r.get::<_, String>(1)?,
                              "display_name": r.get::<_, String>(2)?, "role": r.get::<_, String>(3)?}))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;
    Ok(Json(json!({ "members": rows })).into_response())
}

/// An owner changes a member's role (with step-up). The last owner can't be demoted.
async fn change_member(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path((slug, user_id)): Path<(String, String)>,
    body: Bytes,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let role = b.get("role").and_then(Value::as_str).and_then(Role::parse).ok_or(ApiError::Validation("role".into()))?;
    let (c2, sl) = (caller.clone(), slug.clone());
    let h = s.db.read(move |tx| household_tx(tx, &c2, &sl)).await?;
    if h.role != Role::Owner {
        return Err(ApiError::Forbidden);
    }
    auth::step_up(&s, &ctx, &b, &caller.user_id).await?;
    s.db
        .write(move |tx| -> ApiResult<()> {
            let cur: Option<String> = tx
                .query_row(
                    "SELECT role FROM household_members WHERE household_id = ?1 AND user_id = ?2",
                    params![h.id, user_id],
                    |r| r.get(0),
                )
                .optional()?;
            let cur = cur.ok_or(ApiError::NotFound)?;
            if cur == "owner" && role != Role::Owner {
                let owners: i64 = tx.query_row(
                    "SELECT count(*) FROM household_members WHERE household_id = ?1 AND role = 'owner'",
                    [&h.id],
                    |r| r.get(0),
                )?;
                if owners <= 1 {
                    return Err(ApiError::Conflict);
                }
            }
            tx.execute(
                "UPDATE household_members SET role = ?3 WHERE household_id = ?1 AND user_id = ?2",
                params![h.id, user_id, role.as_str()],
            )?;
            Ok(())
        })
        .await?;
    Ok(Json(json!({"status": "ok"})).into_response())
}

async fn remove_member(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path((slug, user_id)): Path<(String, String)>,
    body: Bytes,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = if body.is_empty() { serde_json::Map::new() } else { json_object(&body)? };
    let (c2, sl) = (caller.clone(), slug.clone());
    let h = s.db.read(move |tx| household_tx(tx, &c2, &sl)).await?;
    if h.role != Role::Owner && user_id != caller.user_id {
        return Err(ApiError::Forbidden);
    }
    auth::step_up(&s, &ctx, &b, &caller.user_id).await?;
    s.db
        .write(move |tx| -> ApiResult<()> {
            let cur: Option<String> = tx
                .query_row(
                    "SELECT role FROM household_members WHERE household_id = ?1 AND user_id = ?2",
                    params![h.id, user_id],
                    |r| r.get(0),
                )
                .optional()?;
            let cur = cur.ok_or(ApiError::NotFound)?;
            if cur == "owner" {
                let owners: i64 = tx.query_row(
                    "SELECT count(*) FROM household_members WHERE household_id = ?1 AND role = 'owner'",
                    [&h.id],
                    |r| r.get(0),
                )?;
                if owners <= 1 {
                    return Err(ApiError::Conflict);
                }
            }
            tx.execute("DELETE FROM household_members WHERE household_id = ?1 AND user_id = ?2", params![h.id, user_id])?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn owner_household(s: &State, caller: &Caller, slug: &str) -> ApiResult<Household> {
    let (c2, sl) = (caller.clone(), slug.to_string());
    let h = s.db.read(move |tx| household_tx(tx, &c2, &sl)).await?;
    if h.role != Role::Owner {
        return Err(ApiError::Forbidden);
    }
    Ok(h)
}

async fn list_invitations(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path(slug): Path<String>,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let h = owner_household(&s, &caller, &slug).await?;
    let now = s.now();
    let rows = s
        .db
        .read(move |tx| -> Result<Vec<Value>, DbError> {
            let mut st = tx.prepare(
                "SELECT id, role, email, nostr_pubkey, expires_utc, accepted_utc, created_utc FROM invitations
                 WHERE household_id = ?1 AND accepted_utc IS NULL AND expires_utc > ?2 ORDER BY created_utc DESC",
            )?;
            let rows = st
                .query_map(params![h.id, now], |r| {
                    Ok(json!({"id": r.get::<_, String>(0)?, "role": r.get::<_, String>(1)?,
                        "email": r.get::<_, Option<String>>(2)?, "nostr_pubkey": r.get::<_, Option<String>>(3)?,
                        "expires_utc": r.get::<_, String>(4)?, "created_utc": r.get::<_, String>(6)?}))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await?;
    Ok(Json(json!({ "invitations": rows })).into_response())
}

async fn create_invitation(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path(slug): Path<String>,
    body: Bytes,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let h = owner_household(&s, &caller, &slug).await?;
    let role = match b.get("role") {
        None | Some(Value::Null) => Role::Contributor,
        Some(v) => v.as_str().and_then(Role::parse).ok_or(ApiError::Validation("role".into()))?,
    };
    let email = match b.get("email") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_str().and_then(normalize_email).ok_or(ApiError::Validation("email".into()))?),
    };
    let npub = match b.get("npub").or_else(|| b.get("nostr_pubkey")) {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_str().and_then(auth::nip98::normalize_pubkey).ok_or(ApiError::Validation("npub".into()))?),
    };
    if email.is_none() && npub.is_none() {
        return Err(ApiError::Validation("email".into()));
    }
    let secret = email.as_ref().map(|_| crate::util::random_secret());
    let id = crate::util::new_id();
    let now = s.clock.now();
    let exp = crate::clock::fmt_utc(now + time::Duration::days(7));
    let (id2, email2, npub2, secret2, exp2) = (id.clone(), email.clone(), npub.clone(), secret.clone(), exp.clone());
    let nows = crate::clock::fmt_utc(now);
    s.db
        .write(move |tx| -> ApiResult<()> {
            tx.execute(
                "INSERT INTO invitations (id, household_id, role, email, token_hash, nostr_pubkey, invited_by_user_id, expires_utc, created_utc)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![id2, h.id, role.as_str(), email2, secret2.as_deref().map(crate::util::secret_hash), npub2, caller.user_id, exp2, nows],
            )?;
            Ok(())
        })
        .await?;
    let mut link = None;
    if let (Some(e), Some(sec)) = (&email, &secret) {
        let url = format!("{}/invite#token={}", s.cfg.public_url, sec);
        let body = format!("You have been invited to {} on {}.\n\nAccept: {url}\n\nThe link works for 7 days.", h.title, s.app.name);
        crate::notify::send_capped_email(&s, e, &format!("Invitation to {}", h.title), &body).await;
        link = Some(url);
    }
    // The link is returned to the inviting owner too, so an invitation works without email.
    Ok((StatusCode::CREATED, Json(json!({"id": id, "role": role.as_str(), "email": email, "nostr_pubkey": npub,
        "expires_utc": exp, "link": link}))).into_response())
}

async fn revoke_invitation(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path((slug, id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let h = owner_household(&s, &caller, &slug).await?;
    let n = s
        .db
        .write(move |tx| -> Result<usize, DbError> {
            Ok(tx.execute("DELETE FROM invitations WHERE id = ?1 AND household_id = ?2 AND accepted_utc IS NULL", params![id, h.id])?)
        })
        .await?;
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /invitations/accept` (TS §8): anonymous accept creates the account, its first way in and
/// its membership in one transaction; a signed-in accept adds the membership and mints nothing.
async fn accept_invitation(AxState(s): AxState<State>, Extension(ctx): Extension<Ctx>, body: Bytes) -> ApiResult<Response> {
    let b = json_object(&body)?;
    if !s.limiter.rate.allow(&format!("accept:{}", crate::auth::limiter::address_key(ctx.ip)), s.clock.unix()) {
        return Err(ApiError::RateLimited);
    }
    let token = b.get("token").and_then(Value::as_str).map(str::to_string);
    let ticket = b.get("signup_ticket").and_then(Value::as_str).map(str::to_string);
    let invitation_id = b.get("invitation_id").and_then(Value::as_str).map(str::to_string);
    let now = s.now();
    let person = ctx.caller.clone().filter(|c| c.is_person());
    if ctx.caller.is_some() && person.is_none() {
        // Tokens can't become people, and can't join households for them either.
        return Err(ApiError::Unauthorized);
    }

    if let Some(caller) = person {
        let n2 = now.clone();
        let slug = s
            .db
            .write(move |tx| -> ApiResult<String> {
                let inv = if let Some(t) = &token {
                    find_invitation_by_token(tx, t, &n2)?
                } else if let Some(id) = &invitation_id {
                    let row: Option<(String, String, Option<String>)> = tx
                        .query_row(
                            "SELECT id, household_id, nostr_pubkey FROM invitations WHERE id = ?1 AND accepted_utc IS NULL AND expires_utc > ?2",
                            params![id, n2],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;
                    let (iid, hid, pk) = row.ok_or(ApiError::NotFound)?;
                    let mine: bool = match pk {
                        Some(pk) => tx
                            .query_row("SELECT 1 FROM user_nostr_keys WHERE pubkey = ?1 AND user_id = ?2", params![pk, caller.user_id], |_| Ok(true))
                            .optional()?
                            .unwrap_or(false),
                        None => false,
                    };
                    if !mine {
                        return Err(ApiError::NotFound);
                    }
                    (iid, hid)
                } else {
                    return Err(ApiError::BadRequest(crate::error::bad::BODY));
                };
                let (iid, hid) = inv;
                let member: bool = tx
                    .query_row("SELECT 1 FROM household_members WHERE household_id = ?1 AND user_id = ?2", params![hid, caller.user_id], |_| Ok(true))
                    .optional()?
                    .unwrap_or(false);
                if member {
                    return Err(ApiError::Conflict);
                }
                let role: String = tx.query_row("SELECT role FROM invitations WHERE id = ?1", [&iid], |r| r.get(0))?;
                tx.execute(
                    "INSERT INTO household_members (household_id, user_id, role, joined_utc) VALUES (?1, ?2, ?3, ?4)",
                    params![hid, caller.user_id, role, n2],
                )?;
                tx.execute(
                    "UPDATE invitations SET accepted_utc = ?2, accepted_user_id = ?3 WHERE id = ?1",
                    params![iid, n2, caller.user_id],
                )?;
                Ok(slug_of(tx, &hid)?)
            })
            .await?;
        return Ok(Json(json!({"status": "ok", "household": slug})).into_response());
    }

    // Anonymous: an invitation for an existing account's verified address is that account's to
    // accept after signing in. Answered before anything else is looked at, the password included.
    if let Some(t) = token.clone() {
        let n = s.now();
        s.db
            .read(move |tx| -> ApiResult<()> {
                let (iid, _) = find_invitation_by_token(tx, &t, &n)?;
                let owned: bool = tx
                    .query_row(
                        "SELECT 1 FROM invitations i JOIN users u ON u.email = i.email AND u.email_verified_utc IS NOT NULL WHERE i.id = ?1",
                        [&iid],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                if owned {
                    return Err(ApiError::Unauthorized);
                }
                Ok(())
            })
            .await?;
    }
    // Anonymous: create the account.
    let username = b.get("username").and_then(Value::as_str).unwrap_or("").to_string();
    let display_name = b.get("display_name").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if !valid_username(&username) {
        return Err(ApiError::Validation("username".into()));
    }
    if display_name.is_empty() || display_name.chars().count() > 200 {
        return Err(ApiError::Validation("display_name".into()));
    }
    let password = b.get("password").and_then(Value::as_str).map(str::to_string);
    let remember = b.get("remember_device").and_then(Value::as_bool).unwrap_or(false);
    let bearer = b.get("bearer").and_then(Value::as_bool).unwrap_or(false);
    let pw_hash = match (&token, &password) {
        (Some(_), Some(p)) => {
            if !auth::password::acceptable(p) {
                return Err(ApiError::Validation("password".into()));
            }
            let p = p.clone();
            Some(tokio::task::spawn_blocking(move || auth::password::hash(&p)).await.map_err(ApiError::internal)?)
        }
        (Some(_), None) => return Err(ApiError::Validation("password".into())),
        _ => None,
    };
    let st = s.clone();
    let (secret, device, slug) = s
        .db
        .write(move |tx| -> ApiResult<(String, Option<String>, String)> {
            let n2 = st.now();
            let (iid, hid, email, pubkey) = if let Some(t) = &token {
                let (iid, hid) = find_invitation_by_token(tx, t, &n2)?;
                let email: Option<String> = tx.query_row("SELECT email FROM invitations WHERE id = ?1", [&iid], |r| r.get(0))?;
                // An invitation whose verified email belongs to an account is for that account: sign in first.
                if let Some(e) = &email {
                    let owned: bool = tx
                        .query_row("SELECT 1 FROM users WHERE email = ?1 AND email_verified_utc IS NOT NULL", [e], |_| Ok(true))
                        .optional()?
                        .unwrap_or(false);
                    if owned {
                        return Err(ApiError::Unauthorized);
                    }
                }
                (iid, hid, email, None)
            } else if let Some(tk) = &ticket {
                let row: Option<(String, String)> = tx
                    .query_row(
                        "SELECT pubkey, invitation_id FROM auth_challenges WHERE challenge = ?1 AND purpose = 'signup'
                         AND used_utc IS NULL AND expires_utc > ?2",
                        params![crate::util::secret_hash(tk), n2],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let (pk, iid) = row.ok_or(ApiError::NotFound)?;
                tx.execute("UPDATE auth_challenges SET used_utc = ?2 WHERE challenge = ?1", params![crate::util::secret_hash(tk), n2])?;
                let taken: bool = tx.query_row("SELECT 1 FROM user_nostr_keys WHERE pubkey = ?1", [&pk], |_| Ok(true)).optional()?.unwrap_or(false);
                if taken {
                    return Err(ApiError::Unauthorized);
                }
                let hid: Option<String> = tx
                    .query_row(
                        "SELECT household_id FROM invitations WHERE id = ?1 AND accepted_utc IS NULL AND expires_utc > ?2",
                        params![iid, n2],
                        |r| r.get(0),
                    )
                    .optional()?;
                (iid, hid.ok_or(ApiError::NotFound)?, None, Some(pk))
            } else {
                return Err(ApiError::BadRequest(crate::error::bad::BODY));
            };
            let exists: bool = tx.query_row("SELECT 1 FROM users WHERE username = ?1", [&username], |_| Ok(true)).optional()?.unwrap_or(false);
            if exists {
                return Err(ApiError::Conflict);
            }
            let uid = crate::util::new_id();
            // The invitation token, not the address, is the credential: the email stays unverified.
            let _ = email;
            if let Some(pk) = &pubkey {
                // The key goes in first so the account is never active without a way in.
                tx.execute(
                    "INSERT INTO users (id, username, display_name, status, created_utc) VALUES (?1, ?2, ?3, 'disabled', ?4)",
                    params![uid, username, display_name, n2],
                )?;
                tx.execute(
                    "INSERT INTO user_nostr_keys (pubkey, user_id, label, added_utc) VALUES (?1, ?2, 'Sign-in key', ?3)",
                    params![pk, uid, n2],
                )?;
                tx.execute("UPDATE users SET status = 'active' WHERE id = ?1", [&uid])?;
            } else {
                tx.execute(
                    "INSERT INTO users (id, username, display_name, password_hash, created_utc) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![uid, username, display_name, pw_hash, n2],
                )?;
            }
            let role: String = tx.query_row("SELECT role FROM invitations WHERE id = ?1", [&iid], |r| r.get(0))?;
            tx.execute(
                "INSERT INTO household_members (household_id, user_id, role, joined_utc) VALUES (?1, ?2, ?3, ?4)",
                params![hid, uid, role, n2],
            )?;
            tx.execute("UPDATE invitations SET accepted_utc = ?2, accepted_user_id = ?3 WHERE id = ?1", params![iid, n2, uid])?;
            let dev = if remember { Some(auth::issue_device(tx, &st, &uid, "Browser")?) } else { None };
            let secret = auth::create_session(tx, &st, &uid, pubkey.as_deref(), pubkey.is_none(), dev.as_ref().map(|d| d.0.as_str()), "Sign-in")?;
            Ok((secret, dev.map(|d| d.1), slug_of(tx, &hid)?))
        })
        .await?;
    session_response(&s, StatusCode::CREATED, &secret, device.as_deref(), bearer, json!({"household": slug}))
}

fn find_invitation_by_token(tx: &Transaction<'_>, token: &str, now: &str) -> ApiResult<(String, String)> {
    let row: Option<(String, String)> = tx
        .query_row(
            "SELECT id, household_id FROM invitations WHERE token_hash = ?1 AND accepted_utc IS NULL AND expires_utc > ?2",
            params![crate::util::secret_hash(token), now],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    row.ok_or(ApiError::NotFound)
}

/// The answer to a sign-in: cookies always; the token in the body only when asked for (`bearer`).
pub fn session_response(
    s: &State,
    status: StatusCode,
    secret: &str,
    device: Option<&str>,
    bearer: bool,
    mut extra: Value,
) -> ApiResult<Response> {
    if bearer {
        extra["token"] = json!(secret);
    }
    extra["status"] = json!("ok");
    let mut resp = (status, Json(extra)).into_response();
    let h = resp.headers_mut();
    let c = auth::set_cookie(&s.cfg, &s.cfg.session_cookie(), secret, "/", auth::SESSION_DAYS * 86400);
    h.append(header::SET_COOKIE, c.parse().map_err(ApiError::internal)?);
    if let Some(d) = device {
        let c = auth::set_cookie(&s.cfg, &s.cfg.device_cookie(), d, "/api/v1/auth", auth::DEVICE_DAYS * 86400);
        h.append(header::SET_COOKIE, c.parse().map_err(ApiError::internal)?);
    }
    Ok(resp)
}

async fn get_preferences(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path(slug): Path<String>,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    if caller.kind != CallerKind::Session && caller.kind != CallerKind::Nip98 && caller.kind != CallerKind::Device {
        // Preferences are the person's own; keys don't read them.
        return Err(ApiError::NotFound);
    }
    let v = s
        .db
        .read(move |tx| -> ApiResult<Value> {
            let h = household_tx(tx, &caller, &slug)?;
            let row: Option<(String, i64, String)> = tx
                .query_row(
                    "SELECT prefs_json, version, updated_utc FROM user_preferences WHERE user_id = ?1 AND household_id = ?2",
                    params![caller.user_id, h.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            Ok(match row {
                Some((p, v, u)) => json!({"preferences": serde_json::from_str::<Value>(&p).unwrap_or(json!({})), "version": v, "updated_utc": u}),
                None => json!({"preferences": {}, "version": 0, "updated_utc": null}),
            })
        })
        .await?;
    Ok(Json(v).into_response())
}

/// `PUT` replaces the person's preferences for the household; `expected_version` guards against a
/// lost update (0 for the first save).
async fn put_preferences(
    AxState(s): AxState<State>,
    Extension(ctx): Extension<Ctx>,
    Path(slug): Path<String>,
    body: Bytes,
) -> ApiResult<Response> {
    let caller = ctx.caller()?.clone();
    let b = json_object(&body)?;
    let prefs = match b.get("preferences") {
        Some(Value::Object(m)) => Value::Object(m.clone()),
        _ => return Err(ApiError::Validation("preferences".into())),
    };
    let text = prefs.to_string();
    if text.len() > 256 * 1024 {
        return Err(ApiError::TooLarge);
    }
    let expected = b.get("expected_version").and_then(Value::as_i64);
    let now = s.now();
    let v = s
        .db
        .write(move |tx| -> ApiResult<i64> {
            let h = household_tx(tx, &caller, &slug)?;
            let cur: Option<i64> = tx
                .query_row(
                    "SELECT version FROM user_preferences WHERE user_id = ?1 AND household_id = ?2",
                    params![caller.user_id, h.id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(e) = expected {
                if e != cur.unwrap_or(0) {
                    return Err(ApiError::Conflict);
                }
            }
            let next = cur.unwrap_or(0) + 1;
            tx.execute(
                "INSERT INTO user_preferences (user_id, household_id, prefs_json, version, updated_utc) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(user_id, household_id) DO UPDATE SET prefs_json = excluded.prefs_json, version = excluded.version, updated_utc = excluded.updated_utc",
                params![caller.user_id, h.id, text, next, now],
            )?;
            Ok(next)
        })
        .await?;
    Ok(Json(json!({"status": "ok", "version": v})).into_response())
}
