//! Who signed in, who was refused, and what changed about their ways in. Whatever a visitor chose is hostile:
//! it is cut, never trusted, and cannot make the log grow without end.

use laravel::context;
use laravel::db::Builder;
use laravel::model::{create, update};
use laravel::prelude::*;

use crate::models::{AccessEvent, AccessEventKind, User};
use crate::services::access_alerts;
use crate::support::visit::{Visit, one_line};

/// The refusals of one origin about one address share a line for this long.
const GROUPING_MINUTES: i64 = 60;
/// Past this many different addresses tried by one origin in that time, the line no longer names any.
const MAX_EMAILS_PER_ORIGIN: i64 = 5;
/// Past this many lines in that time, whatever their origins, they all share one.
const MAX_REFUSALS_PER_HOUR: i64 = 300;
/// How many refusals are kept in the long run, even in a year of attacks.
const MAX_REFUSALS: u64 = 20_000;
const KEPT_YEARS: i64 = 1;

pub const FROM_EVERYWHERE: &str = "Attaque depuis de nombreuses adresses";

/// Set once a sign-in has its line, so that the listeners do not write a second one.
const SIGN_IN_IS_RECORDED: &str = "access.sign_in_is_recorded";

/// Keep what an account did, and warn about it when it concerns its ways in.
pub async fn record(
    user: &User,
    kind: AccessEventKind,
    detail: Option<&str>,
    request: &Request,
) -> laravel::Result<()> {
    if kind == AccessEventKind::SignedIn {
        context::add_hidden(SIGN_IN_IS_RECORDED, true);
    }

    write(user, kind, detail, &Visit::of(request)).await
}

/// Keep that somebody was refused, whether or not the account exists.
pub async fn record_refusal(email: Option<&str>, detail: &str, request: &Request) -> laravel::Result<()> {
    write_refusal(email, detail, &Visit::of(request)).await
}

pub(super) fn sign_in_is_recorded() -> bool {
    context::get_hidden(SIGN_IN_IS_RECORDED).unwrap_or(false)
}

pub async fn write(user: &User, kind: AccessEventKind, detail: Option<&str>, visit: &Visit) -> laravel::Result<()> {
    create!(AccessEvent {
        user_id: user.id,
        email: one_line(&user.email),
        kind,
        detail: detail.map(one_line),
        ip: visit.ip.to_string(),
        ip_network: &visit.network,
        user_agent: visit.user_agent.as_deref(),
        created_at: laravel::now(),
    })
    .await?;

    access_alerts::about(user, kind, detail, visit).await
}

pub async fn write_refusal(email: Option<&str>, detail: &str, visit: &Visit) -> laravel::Result<()> {
    let email = email
        .map(|email| email.trim().to_lowercase())
        .filter(|email| looks_like_an_email(email));
    let user = match &email {
        Some(email) => User::first_where(User::email.eq(email)).await?,
        None => None,
    };

    add_refusal(user.map(|user| user.id), email, detail, visit).await?;

    access_alerts::about_refusals(visit).await
}

/// Add to the line of the same origin, or start one within the limits above.
async fn add_refusal(user_id: Option<i64>, email: Option<String>, detail: &str, visit: &Visit) -> laravel::Result<()> {
    if repeats(&email, Some(&visit.network), detail, visit).await? {
        return Ok(());
    }

    let from_here = recent_refusals()
        .filter(AccessEvent::ip_network.eq(&visit.network))
        .count()
        .await?;
    let (user_id, email) = if i64::try_from(from_here)? < MAX_EMAILS_PER_ORIGIN {
        (user_id, email)
    } else if repeats(&None, Some(&visit.network), detail, visit).await? {
        return Ok(());
    } else {
        (None, None)
    };

    if i64::try_from(recent_refusals().count().await?)? >= MAX_REFUSALS_PER_HOUR {
        if !repeats(&None, None, FROM_EVERYWHERE, visit).await? {
            create!(AccessEvent {
                kind: AccessEventKind::Refused,
                detail: FROM_EVERYWHERE,
                last_seen_at: laravel::now(),
                created_at: laravel::now(),
            })
            .await?;
        }

        return Ok(());
    }

    create!(AccessEvent {
        user_id,
        email,
        kind: AccessEventKind::Refused,
        detail: one_line(detail),
        ip: visit.ip.to_string(),
        ip_network: &visit.network,
        user_agent: visit.user_agent.as_deref(),
        last_seen_at: laravel::now(),
        created_at: laravel::now(),
    })
    .await?;

    Ok(())
}

/// Count one more refusal on the line that already tells it, if there is one.
async fn repeats(email: &Option<String>, network: Option<&str>, detail: &str, visit: &Visit) -> laravel::Result<bool> {
    let same_email = match email {
        Some(email) => AccessEvent::email.eq(email),
        None => AccessEvent::email.is_null(),
    };
    let same_network = match network {
        Some(network) => AccessEvent::ip_network.eq(network),
        None => AccessEvent::ip_network.is_null(),
    };
    let line = recent_refusals()
        .filter(same_email)
        .filter(same_network)
        .latest(AccessEvent::id)
        .first()
        .await?;
    let Some(mut line) = line else {
        return Ok(false);
    };

    // The last reason is the one that counts: "wrong password" ends with "too many attempts".
    update!(line {
        attempts += 1,
        last_seen_at: laravel::now(),
        detail: one_line(detail),
        ip: network.map(|_| visit.ip.to_string()),
        user_agent: network.and(visit.user_agent.as_deref()),
    })
    .await?;

    Ok(true)
}

fn recent_refusals() -> Builder<AccessEvent> {
    AccessEvent::query()
        .filter(AccessEvent::kind.eq(AccessEventKind::Refused))
        .filter(AccessEvent::created_at.gt((laravel::now() - GROUPING_MINUTES.minutes()).timestamp()))
}

/// Forget what is older than a year, and the oldest refusals when there are too many.
pub async fn prune() -> laravel::Result<u64> {
    let mut forgotten = AccessEvent::query()
        .filter(AccessEvent::created_at.lt((laravel::now() - KEPT_YEARS.years()).timestamp()))
        .delete()
        .await?;

    let first_too_many = AccessEvent::query()
        .filter(AccessEvent::kind.eq(AccessEventKind::Refused))
        .latest(AccessEvent::id)
        .offset(MAX_REFUSALS)
        .first()
        .await?;

    if let Some(event) = first_too_many {
        forgotten += AccessEvent::query()
            .filter(AccessEvent::kind.eq(AccessEventKind::Refused))
            .filter(AccessEvent::id.le(event.id))
            .delete()
            .await?;
    }

    Ok(forgotten)
}

/// People sometimes type their password in the field of the address: only what is plainly an address is kept.
fn looks_like_an_email(text: &str) -> bool {
    let Some((name, domain)) = text.rsplit_once('@') else {
        return false;
    };
    let is_label =
        |label: &str| !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');

    text.len() <= 254
        && (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._%+-".contains(&byte))
        && domain.split('.').all(is_label)
        && domain
            .rsplit_once('.')
            .is_some_and(|(_, ending)| ending.len() >= 2 && ending.bytes().all(|byte| byte.is_ascii_alphabetic()))
}

#[cfg(test)]
mod tests {
    use super::looks_like_an_email;

    #[test]
    fn only_what_is_plainly_an_address_is_kept() {
        for text in ["noa@example.com", "a.b+c@mail.example.co.uk"] {
            assert!(looks_like_an_email(text), "{text}");
        }

        for text in [
            "correct horse battery staple",
            "P@ssw0rd!",
            "p@ss.w0rd",
            "secret@localhost",
            "<img src=x>@example.com",
            "a b@example.com",
            "@example.com",
            "a@example.",
            "a@.com",
        ] {
            assert!(!looks_like_an_email(text), "{text}");
        }
    }
}
