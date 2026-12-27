//! The codes that let somebody in once, when the phone or the passkeys are lost. An account that uses
//! an application keeps them with it, as the framework does. The others keep their own.

use laravel::auth::{TwoFactor, TwoFactorCredentials};
use laravel::cache;
use laravel::hash::Password;
use laravel::model::update;
use laravel::prelude::*;
use subtle::ConstantTimeEq;

use crate::models::User;

/// Five characters, a dash, five characters.
const LENGTH: usize = 11;

pub fn remaining(user: &User) -> &[String] {
    match (&user.two_factor, &user.recovery_codes) {
        (Some(credentials), _) => credentials.recovery_codes(),
        (None, Some(codes)) => codes,
        (None, None) => &[],
    }
}

/// Tells a recovery code from the six digits of an application.
pub fn looks_like_one(code: &Password) -> bool {
    code.as_str().trim().len() == LENGTH
}

/// Replace the codes of an account that has no application.
pub async fn renew(user: &mut User) -> laravel::Result<()> {
    // Those the framework would give with an application.
    let codes = TwoFactorCredentials::generate()?.recovery_codes().to_vec();

    keep(user, Some(codes)).await
}

/// Keep these codes, or none, on an account that has no application.
pub async fn keep(user: &mut User, codes: Option<Vec<String>>) -> laravel::Result<()> {
    update!(user { recovery_codes: codes }).await
}

/// Use up a code. Whether it was one of the account.
pub async fn redeem(two_factor: &TwoFactor<User>, user: &User, code: &Password) -> laravel::Result<bool> {
    if !looks_like_one(code) {
        return Ok(false);
    }

    if user.has_two_factor() {
        return match two_factor.verify(user, code).await {
            Ok(_) => Ok(true),
            Err(error) if error.status().is_client_error() => Ok(false),
            Err(error) => Err(error),
        };
    }

    let given = code.as_str().trim().to_ascii_lowercase();

    cache::lock(&format!("recovery-codes:{}", user.id), 10.seconds())?
        .block(5.seconds())
        .get(async || {
            let mut user = User::find_or_fail(user.id).await?;
            let codes = remaining(&user).to_vec();
            let left: Vec<_> = codes
                .iter()
                .filter(|known| !bool::from(known.as_bytes().ct_eq(given.as_bytes())))
                .cloned()
                .collect();

            if left.len() == codes.len() {
                return Ok(false);
            }

            keep(&mut user, Some(left)).await?;

            Ok(true)
        })
        .await
}
