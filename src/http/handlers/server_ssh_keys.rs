use laravel::prelude::*;
use laravel::view::View;

use crate::http::pages::ssh_access_panel::{self, Message};
use crate::models::{Server, User};
use crate::services::guarded_change;
use crate::services::ssh_access;
use crate::services::ssh_access::public_key::NewKey;

/// Without any rule: a refused form is kept in the session, where a private key must never go.
#[laravel::input]
#[validate(authenticated)]
pub struct AddKey {
    account: Option<String>,
    public_key: Option<String>,
}

#[laravel::input]
#[validate(authenticated)]
pub struct RemoveKey {
    #[validate(required, max_length(100))]
    account: String,
    #[validate(required, max_length(100))]
    fingerprint: String,
}

/// Let a key open an account.
pub async fn store(
    server: Server,
    Authenticated(user): Authenticated<User>,
    Valid(form): Valid<AddKey>,
) -> laravel::Result<View> {
    let account = form.account.unwrap_or_default();
    let key = match NewKey::parse(&form.public_key.unwrap_or_default()) {
        Ok(key) => key,
        Err(refusal) => return Ok(refused(&refusal.reason, refusal.is_private)),
    };
    let report = match ssh_access::read(&server).await? {
        Ok(report) => report,
        Err(reason) => return Ok(refused(&reason, false)),
    };
    let change = match ssh_access::addition(&report, &account, &key) {
        Ok(change) => change,
        Err(refusal) => return Ok(refused(&refusal, false)),
    };

    let message = match guarded_change::run(&server, &user, &change).await? {
        Ok(()) => Message::Done(format!("{} peut entrer avec cette clé.", account)),
        Err(reason) => Message::Failed(reason),
    };

    ssh_access_panel::show(&server, Some(message)).await
}

pub async fn destroy(
    server: Server,
    Authenticated(user): Authenticated<User>,
    Valid(form): Valid<RemoveKey>,
) -> laravel::Result<View> {
    let message = match ssh_access::read(&server).await? {
        Err(reason) => Message::Failed(reason),
        Ok(report) => match ssh_access::removal(&server, &report, &form.account, &form.fingerprint) {
            Err(refusal) => Message::Failed(refusal),
            Ok(change) => match guarded_change::run(&server, &user, &change).await? {
                Ok(()) => Message::Done(format!("La clé n'ouvre plus le compte {}.", form.account)),
                Err(reason) => Message::Failed(reason),
            },
        },
    };

    ssh_access_panel::show(&server, Some(message)).await
}

/// The dialog stays open: only its message changes, and its field when it must be emptied.
fn refused(reason: &str, clears_key: bool) -> View {
    view("servers.partials.ssh-refusal", data! { reason, clears_key })
        .with_headers([("HX-Retarget", "#ssh-key-refusal"), ("HX-Reswap", "innerHTML")])
}
