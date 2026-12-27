use laravel::auth::{Authenticated, Passwords};
use laravel::prelude::*;
use laravel::validation::InvalidInput;

use crate::http::handlers::users;
use crate::mail::password_link::PasswordLink;
use crate::models::User;
use crate::support::rights::Rights;

/// Give an account a fresh link to choose a password, when its owner is locked out.
pub async fn store(
    Authenticated(current): Authenticated<User>,
    passwords: Passwords<User>,
    user: User,
) -> laravel::Result<Redirect> {
    // Whoever holds the link can sign in as this account.
    users::ensure_manageable(&Rights::now(&current).await?, &user).await?;

    give(&passwords, &user, format!("Nouveau lien pour {}.", user.name)).await
}

/// Show a link that lets the owner of the account choose a password.
pub(super) async fn give(passwords: &Passwords<User>, user: &User, status: String) -> laravel::Result<Redirect> {
    let mut url = None;

    passwords
        .send_reset_link_with(&user.email, async |user, token| {
            url = Some(PasswordLink::new(&user, &token)?.url);

            Ok(())
        })
        .await?;

    // The framework creates one link a minute at most for each account.
    let Some(url) = url else {
        let mut errors = InvalidInput::new();
        errors.add(
            "connection",
            format!(
                "Un lien vient déjà d'être créé pour {}. Réessaie dans une minute.",
                user.name
            ),
        );

        return Ok(redirect!(users::index).with_errors(errors));
    };

    Ok(redirect!(users::index)
        .with("status", status)
        .with("password_link", url))
}
