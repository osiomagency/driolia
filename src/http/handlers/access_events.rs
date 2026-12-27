use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::view::View;
use serde::{Deserialize, Serialize};

use crate::config::panel::Panel;
use crate::models::{AccessEvent, AccessEventKind, User};
use crate::support::browser;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    SignIns,
    Refusals,
    Changes,
}

impl Family {
    fn kinds(self) -> Vec<AccessEventKind> {
        use AccessEventKind::*;

        match self {
            Self::SignIns => vec![SignedIn, SignedOut, Confirmed],
            Self::Refusals => vec![Refused],
            Self::Changes => vec![
                PasskeyAdded,
                PasskeyRemoved,
                PasswordChanged,
                TwoFactorEnabled,
                TwoFactorDisabled,
                DeviceSignedOut,
                RulesChanged,
                MailChanged,
            ],
        }
    }
}

#[laravel::query]
pub struct Filters {
    kind: Option<Family>,
    account: Option<i64>,
}

#[derive(Serialize)]
struct EventRow {
    label: &'static str,
    is_refusal: bool,
    attempts: i64,
    /// The name of the account, or None when no account has this address.
    name: Option<String>,
    email: Option<String>,
    detail: Option<String>,
    ip: Option<String>,
    browser: Option<String>,
    started_at: Timestamp,
    happened_at: Timestamp,
}

pub async fn index(Query(filters): Query<Filters>) -> laravel::Result<View> {
    let users = User::query().order_by(User::name).get().await?;
    let events = match filters.kind {
        Some(family) => AccessEvent::query().filter(AccessEvent::kind.is_in(family.kinds())),
        None => AccessEvent::query(),
    };
    let page = events
        .filter(AccessEvent::user_id.eq_if_some(filters.account))
        .latest(AccessEvent::created_at)
        .latest(AccessEvent::id)
        .paginate(50)
        .await?
        .with_query_string();
    let events: Vec<_> = page
        .items()
        .iter()
        .map(|event| EventRow {
            label: event.kind.label(),
            is_refusal: event.kind == AccessEventKind::Refused,
            attempts: event.attempts,
            name: users
                .iter()
                .find(|user| Some(user.id) == event.user_id)
                .map(|user| user.name.clone()),
            email: event.email.clone(),
            detail: event.detail.clone(),
            ip: event.ip.clone(),
            browser: event
                .ip
                .as_ref()
                .map(|_| browser::describe(event.user_agent.as_deref())),
            started_at: event.created_at,
            happened_at: event.last_seen_at.unwrap_or(event.created_at),
        })
        .collect();

    Ok(view(
        "access.events",
        data! {
            events,
            kind => filters.kind,
            account => filters.account,
            accounts => users.into_iter().map(|user| (user.id, user.name)).collect::<Vec<_>>(),
            page => page.current_page(),
            last_page => page.last_page(),
            previous_url => page.previous_page_url(),
            next_url => page.next_page_url(),
            timezone => laravel::config().section::<Panel>().timezone.clone(),
        },
    ))
}
