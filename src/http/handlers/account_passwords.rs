use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::validation::{Rule, Rules};

use crate::http::handlers::account_sign_ins;
use crate::models::User;

#[laravel::input]
#[validate(authenticated, form = "password", rules = Self::rules)]
pub struct PasswordChange {
    #[allow(dead_code, reason = "only read by the validation rules")]
    current_password: Option<Password>,
    #[validate(
        required.message("Choisis un nouveau mot de passe."),
        password.message("Le mot de passe doit contenir au moins 12 caractères."),
        confirmed.message("Les deux mots de passe ne sont pas identiques."),
    )]
    password: Password,
}

impl PasswordChange {
    /// An account created through SSO has no current password to give.
    async fn rules(&self, request: &Request, rules: Rules) -> laravel::Result<Rules> {
        let user: Option<User> = request.user().await?;

        if user.is_none_or(|user| user.password.is_none()) {
            return Ok(rules);
        }

        Ok(rules.field(
            "current_password",
            [
                Rule::required().message("Indique ton mot de passe actuel."),
                Rule::current_password().message("Mot de passe actuel incorrect."),
            ],
        ))
    }
}

/// Change the password, or choose a first one on an account created through SSO.
pub async fn update(auth: Auth<User>, Valid(form): Valid<PasswordChange>) -> laravel::Result<Redirect> {
    auth.update_password(&form.password).await?;

    Ok(
        redirect!(account_sign_ins::index)
            .with("status", "Mot de passe changé. Les autres appareils sont déconnectés."),
    )
}
