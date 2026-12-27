use laravel::prelude::*;
use laravel::view::View;

use crate::http::pages::ssh_access_panel::{self, Message};
use crate::models::{Server, User};
use crate::services::guarded_change;
use crate::services::ssh_access;
use crate::services::ssh_access::sign_in_rules::{PasswordRule, RootRule, SignInRules};

#[laravel::input]
#[validate(authenticated)]
pub struct UpdateSignInRules {
    #[validate(required)]
    passwords: PasswordRule,
    /// Missing, root keeps the rule it has.
    root: Option<RootRule>,
    /// The person has read which accounts will have no way in.
    #[serde(default)]
    is_confirmed: bool,
}

pub async fn index(server: Server) -> laravel::Result<View> {
    ssh_access_panel::show(&server, None).await
}

/// Change who may sign in with a password, and what root may do.
pub async fn update(
    server: Server,
    Authenticated(user): Authenticated<User>,
    Valid(form): Valid<UpdateSignInRules>,
) -> laravel::Result<View> {
    let message = change(&server, &user, &form).await?;

    ssh_access_panel::show(&server, Some(message)).await
}

async fn change(server: &Server, user: &User, form: &UpdateSignInRules) -> laravel::Result<Message> {
    let report = match ssh_access::read(server).await? {
        Ok(report) => report,
        Err(reason) => return Ok(Message::Failed(reason)),
    };
    let Some(current) = SignInRules::of(&report) else {
        return Ok(Message::Failed(
            "Les règles actuelles de ce serveur n'ont pas pu être lues.".to_owned(),
        ));
    };
    let rules = SignInRules {
        passwords: form.passwords,
        root: form.root.unwrap_or(current.root),
    };

    if rules == current {
        return Ok(Message::Done("Ces règles sont déjà en place.".to_owned()));
    }

    let change = match ssh_access::rules_change(server, &report, rules) {
        Ok(change) => change,
        Err(refusal) => return Ok(Message::Failed(refusal)),
    };
    let locked_out = ssh_access::locked_out(server, &report, rules);

    if !locked_out.is_empty() && !form.is_confirmed {
        return Ok(Message::Confirm {
            rules,
            locked_out: locked_out.into_iter().map(str::to_owned).collect(),
        });
    }

    Ok(match guarded_change::run(server, user, &change).await? {
        Ok(()) => Message::Done("Les règles de connexion ont changé. Les sessions ouvertes le restent.".to_owned()),
        Err(reason) => Message::Failed(reason),
    })
}
