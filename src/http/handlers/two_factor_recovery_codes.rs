use laravel::auth::{Authenticated, TwoFactor};
use laravel::prelude::*;
use laravel::validation::InvalidInput;

use crate::http::handlers::account_sign_ins;
use crate::models::User;
use crate::services::{passkeys, recovery_codes};

/// Replace the recovery codes, and show the new ones.
pub async fn store(
    Authenticated(mut user): Authenticated<User>,
    two_factor: TwoFactor<User>,
) -> laravel::Result<Redirect> {
    let had_codes = !recovery_codes::remaining(&user).is_empty();

    if user.has_two_factor() {
        two_factor.regenerate_recovery_codes().await?;
    } else if !passkeys::usable(&user).await?.is_empty() {
        recovery_codes::renew(&mut user).await?;
    } else {
        let mut errors = InvalidInput::new();
        errors.add(
            "recovery_codes",
            "Les codes de secours remplacent une clé d'accès ou l'application de codes : ajoute d'abord l'une des deux.",
        );

        return Ok(redirect!(account_sign_ins::index).with_errors(errors));
    }

    Ok(redirect!(account_sign_ins::index)
        .with(
            "status",
            if had_codes {
                "Nouveaux codes de secours créés. Les anciens ne marchent plus."
            } else {
                "Codes de secours créés."
            },
        )
        .with("shows_recovery_codes", true))
}
