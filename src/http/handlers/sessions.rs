use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::rate_limit::Limit;
use laravel::validation::invalid;

use crate::http::handlers::{registrations, servers, social_logins};
use crate::models::User;
use crate::services::identity::{self, Method};
use crate::services::panel_access;
use crate::services::passkeys::{self, Site};

#[laravel::input]
#[validate(anyone)]
pub struct Login {
    #[transform(lowercase)]
    #[validate(
        required.message("Indique ton adresse e-mail."),
        email.message("Cette adresse e-mail n'est pas valide."),
    )]
    email: String,
    #[validate(required.message("Indique ton mot de passe."))]
    password: Password,
    #[serde(default)]
    remember: bool,
}

/// Show the login page, or the creation of the first account on a new panel.
#[laravel::auth::page(login)]
pub async fn create(session: Session) -> laravel::Result<Response> {
    if !panel_access::is_claimed().await? && !session.has("errors") {
        return Ok(redirect!(registrations::create).into_response());
    }

    Ok(view(
        "auth.login",
        data! {
            providers => social_logins::offered(),
            origin => Site::current().ok().map(|site| site.origin()),
            passkeys_were_left_behind => passkeys::were_left_behind().await?,
        },
    )
    .into_response())
}

pub async fn store(auth: Auth<User>, session: Session, Valid(form): Valid<Login>) -> laravel::Result<Redirect> {
    if !panel_access::lists(&form.email) {
        invalid!(email => "Adresse e-mail ou mot de passe incorrect.");
    }

    // Refused as a wrong password would be: the answer must not tell that the password is the right one.
    let refuses_passwords = User::first_where(User::email.eq(&form.email))
        .await?
        .is_some_and(|user| user.only_passkeys);
    let password = if refuses_passwords {
        laravel::str::random(64).into()
    } else {
        form.password
    };

    let user = auth
        .attempt(&form.email, &password)
        .remember(form.remember)
        .throttle(Limit::per_minute(5))
        .await?;
    identity::signed_in(&session, &user, Method::Password).await?;

    Ok(Redirect::intended(servers::index, ()))
}

pub async fn destroy(auth: Auth<User>) -> laravel::Result<Redirect> {
    auth.logout().await?;

    Ok(redirect!(create))
}
