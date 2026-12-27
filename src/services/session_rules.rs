//! How long a session lasts. The server decides at each request, whatever the cookies say.

use laravel::prelude::*;

use crate::models::AccessRules;

/// Even used every day, a session ends then and its owner signs in again.
pub const MAX_DAYS: i64 = 14;

/// The durations offered for a session nobody uses, with their names.
pub const IDLE_CHOICES: [(i64, &str); 5] = [
    (30, "30 minutes"),
    (120, "2 heures"),
    (720, "12 heures"),
    (4_320, "3 jours"),
    (10_080, "7 jours"),
];

/// Where the framework keeps the account of a session.
const USER_ID: &str = "_auth.web.id";
const SIGNED_IN_AT: &str = "access.signed_in_at";
const LAST_USED_AT: &str = "access.last_used_at";
const IS_REMEMBERED: &str = "access.is_remembered";

pub fn is_signed_in(session: &Session) -> bool {
    session.has(USER_ID)
}

/// Start counting, when somebody has just signed in.
pub fn start(session: &Session, is_remembered: bool) {
    session.put(SIGNED_IN_AT, now());
    session.put(LAST_USED_AT, now());
    session.put(IS_REMEMBERED, is_remembered);
}

/// Whether the browser keeps the cookie once it is closed.
pub fn is_remembered(session: &Session) -> bool {
    session.get(IS_REMEMBERED).unwrap_or(false)
}

/// Count this request as a use of the session, or close it when it is over. Returns whether it was closed.
pub async fn enforce(session: &Session) -> laravel::Result<bool> {
    if !is_signed_in(session) {
        return Ok(false);
    }

    // The sessions opened before these rules start now.
    let signed_in_at = session.get(SIGNED_IN_AT).unwrap_or_else(now);
    let last_used_at = session.get(LAST_USED_AT).unwrap_or_else(now);
    let idle_minutes = AccessRules::idle_limit().await?;

    let reason = if now() - last_used_at >= idle_minutes * 60 {
        format!(
            "Session fermée après {} sans utilisation. Reconnecte-toi.",
            describe(idle_minutes)
        )
    } else if now() - signed_in_at >= MAX_DAYS * 86_400 {
        format!("Une session dure {MAX_DAYS} jours au plus. Reconnecte-toi.")
    } else {
        session.put(SIGNED_IN_AT, signed_in_at);
        session.put(LAST_USED_AT, now());

        return Ok(false);
    };

    session.invalidate()?;
    session.flash("status", reason);

    Ok(true)
}

/// Whether a stored session is past its longest life, from what it holds.
pub fn is_too_old(payload: &serde_json::Value) -> bool {
    payload["access"]["signed_in_at"]
        .as_i64()
        .is_some_and(|signed_in_at| now() - signed_in_at >= MAX_DAYS * 86_400)
}

/// The last activity before which a session is closed.
pub async fn idle_since() -> laravel::Result<laravel::time::Timestamp> {
    Ok((laravel::now() - AccessRules::idle_limit().await?.minutes()).timestamp())
}

pub fn describe(idle_minutes: i64) -> String {
    IDLE_CHOICES
        .iter()
        .find(|(minutes, _)| *minutes == idle_minutes)
        .map_or_else(|| format!("{idle_minutes} minutes"), |(_, name)| (*name).to_owned())
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}
