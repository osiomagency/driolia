//! Decides who may have an account on the panel.

use laravel::cache;
use laravel::http::Request;
use laravel::time::ToSpan;
use laravel::validation::{Field, RuleError, ValidationRule};
use url::Url;

use crate::config::panel::Panel;
use crate::models::{Role, User};
use crate::support::networks;

/// A validation rule: the address may have an account, according to the allow-list.
pub struct ListedEmail;

impl ValidationRule for ListedEmail {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        match field.value.and_then(|value| value.as_str()) {
            Some(email) if !lists(email) => {
                Err(field.reject("Cette adresse n'est pas dans la liste PANEL_ALLOWED_EMAILS."))
            }
            _ => Ok(()),
        }
    }
}

/// Check that the panel is free and create its owner in one go: two people arriving at the same
/// moment must not both become the owner.
pub async fn one_at_a_time<T, F>(claim: impl FnOnce() -> F) -> laravel::Result<T>
where
    F: Future<Output = laravel::Result<T>>,
{
    cache::lock("claim-panel", 10.seconds())?
        .block(5.seconds())
        .get(claim)
        .await
}

/// Change the accounts or the roles one at a time: what was checked before a change is still true
/// when it is made.
pub async fn changing_accounts<T, F>(change: impl FnOnce() -> F) -> laravel::Result<T>
where
    F: Future<Output = laravel::Result<T>>,
{
    cache::lock("panel-accounts", 10.seconds())?
        .block(5.seconds())
        .get(change)
        .await
}

/// Whether the panel keeps an administrator who can sign in once this account is gone, or is no longer one.
pub async fn has_another_administrator(user: &User) -> laravel::Result<bool> {
    let others = User::query()
        .filter(User::role_id.eq(Role::ADMIN))
        .filter(User::id.ne(user.id))
        .get()
        .await?;

    Ok(others.iter().any(still_allows))
}

/// Whether somebody already owns the panel. Accounts that were added but never
/// chose a password do not count: nobody can sign in with them yet.
pub async fn is_claimed() -> laravel::Result<bool> {
    User::query().filter(User::is_able_to_sign_in()).exists().await
}

/// Whether an address may have an account, according to the allow-list. Without a list, any may.
pub fn lists(email: &str) -> bool {
    let allowed_emails = allowed_emails();

    allowed_emails.is_empty() || allowed_emails.contains(&normalize(email))
}

/// Whether an account with this verified e-mail address may sign in through SSO.
///
/// With an allow-list, only listed addresses get in. Without one, the first
/// account to sign in claims the panel and only known accounts get in afterwards.
pub async fn allows(email: &str) -> laravel::Result<bool> {
    let email = normalize(email);

    if email.is_empty() || !lists(&email) {
        return Ok(false);
    }

    Ok(!allowed_emails().is_empty()
        || !is_claimed().await?
        || User::query().filter(User::email.eq(&email)).exists().await?)
}

/// Whether a signed-in account is still welcome, for example after the allow-list changed.
pub fn still_allows(user: &User) -> bool {
    user.can_sign_in() && lists(&user.email)
}

/// Whether signing in through SSO may make the first account. The addresses in PANEL_ALLOWED_EMAILS were chosen on
/// the machine; without them, only somebody who is on it may own the panel.
pub async fn may_claim(request: &Request) -> laravel::Result<bool> {
    Ok(!allowed_emails().is_empty() || is_local(request) || is_claimed().await?)
}

/// The host of APP_URL, the only one the panel answers to.
pub fn own_host() -> String {
    Url::parse(&laravel::config().app.url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default()
}

/// Whether this request can only come from the machine of the panel. Then whoever opens it first may own it;
/// anywhere else, that would be the first stranger to find it.
pub fn is_local(request: &Request) -> bool {
    // Left by the proxies and the tunnels, even those the panel was not told about.
    const TRACES: [&str; 6] = [
        "via",
        "x-real-ip",
        "forwarded",
        "x-forwarded-for",
        "cf-connecting-ip",
        "cf-ray",
    ];

    networks::is_local_name(&own_host())
        && networks::is_local_name(&request.host())
        && request.ip().to_canonical().is_loopback()
        && TRACES.iter().all(|trace| request.header(*trace).is_none())
}

pub fn normalize(email: &str) -> String {
    email.trim().to_lowercase()
}

fn allowed_emails() -> Vec<String> {
    laravel::config()
        .section::<Panel>()
        .allowed_emails
        .iter()
        .map(|email| normalize(email))
        .filter(|email| !email.is_empty())
        .collect()
}
