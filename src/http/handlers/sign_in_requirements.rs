//! The only page open to an account that has nothing of what the panel asks everybody for: it is made there.

use laravel::auth::{Authenticated, TwoFactor};
use laravel::prelude::*;

use crate::http::handlers::account_sign_ins::{TwoFactorSetup, suggested_name};
use crate::http::handlers::servers;
use crate::models::{SignInLevel, User};
use crate::services::identity::{self, Access, Proof};
use crate::services::passkeys::Site;

pub async fn show(
    Authenticated(user): Authenticated<User>,
    two_factor: TwoFactor<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let Access::MustEnroll(level) = identity::access(&session, &user).await? else {
        return Ok(redirect!(servers::index).into_response());
    };
    let site = Site::current();

    Ok(view(
        "auth.protect",
        data! {
            accepts_application => level < SignInLevel::Passkey,
            is_recovered => Proof::of(&session, &user).is_recovered,
            origin => site.as_ref().ok().map(Site::origin),
            unavailable => site.err(),
            suggested_name => suggested_name(&user, &request).await?,
            two_factor_setup => TwoFactorSetup::pending(&two_factor)?,
        },
    )
    .into_response())
}
