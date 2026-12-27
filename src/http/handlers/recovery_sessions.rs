//! The way in when the passkeys are lost: the password, and a recovery code instead of the passkey.

use laravel::auth::{Auth, TwoFactor};
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::validation::{ValidRequest, invalid};
use laravel::view::View;

use crate::http::handlers::servers;
use crate::models::{AccessEventKind, User};
use crate::services::identity::{self, Method};
use crate::services::{access_log, panel_access, recovery_codes};

#[laravel::input]
#[validate(anyone)]
pub struct Recovery {
    #[transform(lowercase)]
    #[validate(
        required.message("Indique ton adresse e-mail."),
        email.message("Cette adresse e-mail n'est pas valide."),
    )]
    email: String,
    #[validate(required.message("Indique ton mot de passe."))]
    password: Password,
    #[validate(required.message("Indique un code de secours."))]
    recovery_code: Password,
}

pub async fn create() -> View {
    view("auth.recovery", data! {})
}

pub async fn store(
    auth: Auth<User>,
    two_factor: TwoFactor<User>,
    session: Session,
    input: ValidRequest<Recovery>,
) -> laravel::Result<Redirect> {
    let (form, request) = input.into_parts();
    let key = format!("recovery:{}|{}", form.email, request.ip_network());

    // Counted before anything is checked, so that the limit says nothing of what was right.
    if let Err(limit) = rate_limit::attempt(&key, Limit::per_minute(5)).await? {
        let seconds = limit.retry_after().as_secs().max(1);

        invalid!(email => format!("Trop d'essais. Réessaie dans {seconds} s."));
    }

    let user = if panel_access::lists(&form.email) {
        auth.validate(&form.email, &form.password).await?
    } else {
        None
    };
    let is_right = match &user {
        Some(user) => recovery_codes::redeem(&two_factor, user, &form.recovery_code).await?,
        None => false,
    };

    let Some(user) = user.filter(|_| is_right) else {
        access_log::record_refusal(Some(&form.email), "Mot de passe ou code de secours incorrect", &request).await?;

        invalid!(email => "Adresse, mot de passe ou code de secours incorrect.");
    };

    let method = Method::RecoveryCode;

    auth.login(&user).await?;
    identity::signed_in(&session, &user, method).await?;
    access_log::record(&user, AccessEventKind::SignedIn, Some(&method.label()), &request).await?;

    Ok(Redirect::intended(servers::index, ()))
}
