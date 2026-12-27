//! The creation of the first account, the one that owns the panel. Signing up is closed
//! afterwards: the panel holds the keys of every server.

use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::model::create;
use laravel::prelude::*;
use laravel::validation::InvalidInput;

use crate::http::handlers::{servers, sessions, social_logins};
use crate::models::{Role, User};
use crate::services::identity::{self, Method};
use crate::services::panel_access::{self, ListedEmail};

#[laravel::input(fills = User)]
#[validate(anyone)]
pub struct Registration {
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
        unique(User::email).message("Un compte existe déjà avec cette adresse."),
        ListedEmail,
    )]
    email: String,
    #[validate(
        required.message("Choisis un mot de passe."),
        password.message("Le mot de passe doit contenir au moins 12 caractères."),
        confirmed.message("Les deux mots de passe ne sont pas identiques."),
    )]
    password: Password,
}

pub async fn create() -> laravel::Result<Response> {
    if panel_access::is_claimed().await? {
        return Ok(refuse().into_response());
    }

    Ok(view("auth.register", data! { providers => social_logins::offered() }).into_response())
}

pub async fn store(auth: Auth<User>, session: Session, Valid(form): Valid<Registration>) -> laravel::Result<Redirect> {
    let user = panel_access::one_at_a_time(async || {
        if panel_access::is_claimed().await? {
            return Ok(None);
        }

        create!(User {
            role_id: Role::ADMIN,
            ..form
        })
        .await
        .map(Some)
    })
    .await?;

    let Some(user) = user else {
        return Ok(refuse());
    };

    auth.login(&user).await?;
    identity::signed_in(&session, &user, Method::Password).await?;

    Ok(redirect!(servers::index).with("status", format!("Bienvenue {}, le panel est à toi.", user.name)))
}

fn refuse() -> Redirect {
    let mut errors = InvalidInput::new();
    errors.add(
        "sso",
        "Ce panel a déjà un propriétaire. Demande-lui de te créer un compte.",
    );

    redirect!(sessions::create).with_errors(errors)
}
