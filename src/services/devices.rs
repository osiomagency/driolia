//! The browsers of an account: the sessions they have open, and those it has already signed in from.

use laravel::db::{self, Builder, col};
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::models::{KnownDevice, User};
use crate::services::session_rules;
use crate::support::browser;

/// Holds the token of a known device. Signing out leaves it: it opens nothing by itself.
pub const COOKIE: &str = "driolia_device";
const TOKEN_LENGTH: usize = 40;
const KEPT_DAYS: i64 = 400;
/// How long the session of somebody who never signed in is kept.
const GUEST_HOURS: i64 = 2;

#[derive(Debug, Serialize)]
pub struct OpenSession {
    /// Stands for the session in the pages: the id itself would open the panel.
    pub reference: String,
    pub is_current: bool,
    pub browser: String,
    pub ip: Option<String>,
    pub last_activity: Timestamp,
}

#[derive(db::FromRow)]
struct SessionRow {
    id: String,
    ip_address: Option<String>,
    user_agent: Option<String>,
    payload: String,
    last_activity: Timestamp,
}

pub fn reference(session_id: &str) -> String {
    hash(&format!("session:{session_id}")).chars().take(32).collect()
}

/// The sessions an account still has open, the current one first, then the last used.
pub async fn open_sessions(user: &User, current_id: &str) -> laravel::Result<Vec<OpenSession>> {
    let mut sessions: Vec<_> = rows(user)
        .await?
        .into_iter()
        .map(|row| OpenSession {
            reference: reference(&row.id),
            is_current: row.id == current_id,
            browser: browser::describe(row.user_agent.as_deref()),
            ip: row.ip_address,
            last_activity: row.last_activity,
        })
        .collect();
    sessions.sort_by_key(|session| !session.is_current);

    Ok(sessions)
}

/// Close one session of an account. Returns what it ran on, or None when it is already gone.
pub async fn close(user: &User, reference_to_close: &str) -> laravel::Result<Option<String>> {
    let row = rows(user)
        .await?
        .into_iter()
        .find(|row| reference(&row.id) == reference_to_close);
    let Some(row) = row else {
        return Ok(None);
    };

    forget(user, [row.id]).await?;

    Ok(Some(browser::describe(row.user_agent.as_deref())))
}

/// Close every session of an account except this one, if any. Returns how many there were.
pub async fn close_all_but(user: &User, kept_id: Option<&str>) -> laravel::Result<usize> {
    let ids: Vec<_> = rows(user)
        .await?
        .into_iter()
        .map(|row| row.id)
        .filter(|id| kept_id != Some(id.as_str()))
        .collect();
    let count = ids.len();
    forget(user, ids).await?;

    Ok(count)
}

/// The token of a device this account has already signed in from.
pub async fn known(user_id: i64, token: Option<&str>) -> laravel::Result<Option<KnownDevice>> {
    let Some(token) = token.filter(|token| is_token(token)) else {
        return Ok(None);
    };

    KnownDevice::query()
        .filter(KnownDevice::user_id.eq(user_id))
        .filter(KnownDevice::token_hash.eq(hash(token)))
        .first()
        .await
}

/// Remember the browser that has just signed in. Returns its token, and whether it is new to the account.
pub async fn remember(user: &User, token: Option<String>, session_id: &str) -> laravel::Result<(String, bool)> {
    let token = token
        .filter(|token| is_token(token))
        .unwrap_or_else(|| laravel::str::random(TOKEN_LENGTH));

    if let Some(mut device) = known(user.id, Some(&token)).await? {
        update!(device {
            session_reference: reference(session_id),
            last_seen_at: laravel::now(),
        })
        .await?;

        return Ok((token, false));
    }

    create!(KnownDevice {
        user_id: user.id,
        token_hash: hash(&token),
        session_reference: reference(session_id),
        created_at: laravel::now(),
        last_seen_at: laravel::now(),
    })
    .await?;

    Ok((token, true))
}

/// Follow a session that gets a new id, for example when its password changes.
pub async fn session_moved(old_id: &str, new_id: &str) -> laravel::Result<()> {
    KnownDevice::query()
        .filter(KnownDevice::session_reference.eq(reference(old_id)))
        .update()
        .session_reference(reference(new_id))
        .await?;

    Ok(())
}

/// Delete the sessions that are over and the devices that have not come for long.
pub async fn prune() -> laravel::Result<u64> {
    let before = |hours: i64| (laravel::now() - hours.hours()).timestamp();
    let guests = table()
        .filter(col("user_id").is_null() & col("last_activity").lt(before(GUEST_HOURS)))
        .delete()
        .await?;
    let unused = table()
        .filter(col("user_id").is_not_null() & col("last_activity").lt(session_rules::idle_since().await?))
        .delete()
        .await?;

    KnownDevice::query()
        .filter(KnownDevice::last_seen_at.lt(before(KEPT_DAYS * 24)))
        .delete()
        .await?;

    Ok(guests + unused)
}

/// A closed browser is no longer known: if somebody took its cookies, the token went with them.
async fn forget(user: &User, ids: impl IntoIterator<Item = String>) -> laravel::Result<()> {
    for id in ids {
        table()
            .filter(col("id").eq(id.as_str()) & col("user_id").eq(user.id))
            .delete()
            .await?;
        KnownDevice::query()
            .filter(KnownDevice::user_id.eq(user.id))
            .filter(KnownDevice::session_reference.eq(reference(&id)))
            .delete()
            .await?;
    }

    Ok(())
}

async fn rows(user: &User) -> laravel::Result<Vec<SessionRow>> {
    let rows: Vec<SessionRow> = table()
        .select(["id", "ip_address", "user_agent", "payload", "last_activity"])
        .filter(col("user_id").eq(user.id) & col("last_activity").gt(session_rules::idle_since().await?))
        .latest("last_activity")
        .get()
        .await?;

    Ok(rows
        .into_iter()
        .filter(|row| serde_json::from_str(&row.payload).map_or(true, |payload| !session_rules::is_too_old(&payload)))
        .collect())
}

fn table() -> Builder {
    db::table(laravel::config().session.table.as_str())
}

fn is_token(token: &str) -> bool {
    token.len() == TOKEN_LENGTH && token.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// The tokens and the ids are long and random: unlike a password, they need no slow hash.
fn hash(secret: &str) -> String {
    Sha256::digest(secret.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
