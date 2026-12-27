use laravel::auth::Authenticated;
use laravel::hash::Password;
use laravel::model::update;
use laravel::prelude::*;
use laravel::validation::{Rule, Rules};
use laravel::view::View;

use crate::models::User;
use crate::services::panel_access::ListedEmail;
use crate::support::rights::Rights;

#[laravel::input]
#[validate(authenticated, form = "profile", rules = Self::rules)]
pub struct Profile {
    #[validate(
        required.message("Indique ton nom."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    name: String,
    #[transform(lowercase)]
    #[validate(
        required.message("Indique ton adresse e-mail."),
        email.message("Cette adresse e-mail n'est pas valide."),
        max_length(255),
        unique(User::email, ignore = user).message("Un autre compte utilise déjà cette adresse."),
        ListedEmail,
    )]
    email: String,
    #[allow(dead_code, reason = "only read by the validation rules")]
    profile_password: Option<Password>,
}

impl Profile {
    /// Changing the address asks for the password: whoever holds the address can reset it.
    async fn rules(&self, request: &Request, rules: Rules) -> laravel::Result<Rules> {
        let user: Option<User> = request.user().await?;
        let must_confirm = user.is_some_and(|user| user.password.is_some() && user.email != self.email);

        if !must_confirm {
            return Ok(rules);
        }

        Ok(rules.field(
            "profile_password",
            [
                Rule::required().message("Confirme ton mot de passe pour changer d'adresse."),
                Rule::current_password().message("Mot de passe incorrect."),
            ],
        ))
    }
}

pub async fn edit(Authenticated(user): Authenticated<User>, rights: Rights) -> View {
    view(
        "account.edit",
        data! {
            name => &user.name,
            email => &user.email,
            role_name => rights.role_name,
            has_password => user.password.is_some(),
        },
    )
}

pub async fn update(
    Authenticated(mut user): Authenticated<User>,
    Valid(form): Valid<Profile>,
) -> laravel::Result<Redirect> {
    update!(user {
        name: &form.name,
        email: &form.email
    })
    .await?;

    Ok(Redirect::back().with("status", "Profil enregistré."))
}
