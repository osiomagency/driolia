//! The code of an application, asked after the password. Its forms are on the page « Connexion » of the account.

use laravel::auth::{Authenticated, TwoFactor};
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::validation::InvalidInput;

use crate::http::handlers::{account_passkeys, account_sign_ins, sign_in_requirements};
use crate::models::{Passkey, User};
use crate::services::identity::{self, Access, Means, Method};
use crate::services::recovery_codes;

#[laravel::input]
#[validate(authenticated)]
pub struct FirstCode {
    #[validate(required.message("Indique le code affiché par l'application."))]
    code: Password,
}

/// Start the setup: the page then shows the QR code.
pub async fn store(
    Authenticated(user): Authenticated<User>,
    two_factor: TwoFactor<User>,
    session: Session,
) -> laravel::Result<Redirect> {
    two_factor.enable().await?;

    if identity::access(&session, &user).await? == Access::Open {
        Ok(redirect!(account_sign_ins::index))
    } else {
        Ok(redirect!(sign_in_requirements::show))
    }
}

/// Turn it on, once the application gave a valid code.
pub async fn update(
    Authenticated(user): Authenticated<User>,
    two_factor: TwoFactor<User>,
    session: Session,
    Valid(form): Valid<FirstCode>,
) -> laravel::Result<Redirect> {
    two_factor.confirm(&form.code).await?;

    // The framework just made new ones, kept with the application.
    recovery_codes::keep(&mut User::find_or_fail(user.id).await?, None).await?;
    identity::enrolled(&session, &user, Method::Code);

    Ok(redirect!(account_sign_ins::index)
        .with("status", "Application activée. Garde tes codes de secours.")
        .with("shows_recovery_codes", true))
}

pub async fn destroy(
    Authenticated(user): Authenticated<User>,
    two_factor: TwoFactor<User>,
) -> laravel::Result<Redirect> {
    // Giving up a setup takes nothing away.
    if !user.has_two_factor() {
        two_factor.disable().await?;

        return Ok(redirect!(account_sign_ins::index));
    }

    let left = Means::of(&user).await?.without_application();

    if let Some(refusal) = account_passkeys::refusal_to_keep_only(&user, &left).await? {
        let mut errors = InvalidInput::new();
        errors.add("two_factor", refusal);

        return Ok(redirect!(account_sign_ins::index).with_errors(errors));
    }

    let codes = recovery_codes::remaining(&user).to_vec();
    let still_serve = !Passkey::of(&user).await?.is_empty();

    two_factor.disable().await?;

    if still_serve {
        recovery_codes::keep(&mut User::find_or_fail(user.id).await?, Some(codes)).await?;
    }

    Ok(redirect!(account_sign_ins::index).with("status", "Application désactivée."))
}
