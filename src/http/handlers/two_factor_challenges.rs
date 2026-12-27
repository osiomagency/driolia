//! The second step of signing in: a code from the phone, or a recovery code.

use laravel::auth::TwoFactor;
use laravel::hash::Password;
use laravel::prelude::*;

use crate::http::handlers::{servers, sessions};
use crate::models::User;
use crate::services::identity::{self, Method};
use crate::services::recovery_codes;

#[laravel::input]
#[validate(anyone)]
pub struct Challenge {
    #[validate(required.message("Indique un code."))]
    code: Password,
}

#[laravel::auth::page(two_factor_challenge)]
pub async fn create(two_factor: TwoFactor<User>) -> laravel::Result<Response> {
    if two_factor.challenged_user().await?.is_none() {
        return Ok(redirect!(sessions::create).into_response());
    }

    Ok(view("auth.two-factor-challenge", data! {}).into_response())
}

pub async fn store(
    two_factor: TwoFactor<User>,
    session: Session,
    Valid(form): Valid<Challenge>,
) -> laravel::Result<Redirect> {
    let user = two_factor.challenge(&form.code).await?;
    let method = if recovery_codes::looks_like_one(&form.code) {
        Method::RecoveryCode
    } else {
        Method::Code
    };
    identity::signed_in(&session, &user, method).await?;

    Ok(Redirect::intended(servers::index, ()))
}
