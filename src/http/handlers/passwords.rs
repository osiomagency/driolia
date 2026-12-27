use laravel::auth::Passwords;
use laravel::hash::Password;
use laravel::mail;
use laravel::prelude::*;
use laravel::view::View;

use crate::http::handlers::sessions;
use crate::mail::outbox;
use crate::mail::password_link::PasswordLink;
use crate::models::User;

#[laravel::input]
#[validate(anyone)]
pub struct ForgottenPassword {
    #[transform(lowercase)]
    #[validate(
        required.message("Indique ton adresse e-mail."),
        email.message("Cette adresse e-mail n'est pas valide."),
    )]
    email: String,
}

#[laravel::query]
pub struct ResetLink {
    #[default]
    email: String,
}

#[laravel::input]
#[validate(anyone)]
pub struct NewPassword {
    #[validate(required)]
    token: String,
    #[transform(lowercase)]
    #[validate(
        required.message("Indique ton adresse e-mail."),
        email.message("Cette adresse e-mail n'est pas valide."),
    )]
    email: String,
    #[validate(
        required.message("Choisis un mot de passe."),
        password.message("Le mot de passe doit contenir au moins 12 caractères."),
        confirmed.message("Les deux mots de passe ne sont pas identiques."),
    )]
    password: Password,
}

pub async fn create() -> laravel::Result<View> {
    Ok(view(
        "auth.forgot-password",
        data! { mail_is_configured => outbox::is_configured().await? },
    ))
}

/// Send a reset link. The answer is the same whether the account exists or not, and does not
/// wait for the mail provider: the delay would tell.
pub async fn store(passwords: Passwords<User>, Valid(form): Valid<ForgottenPassword>) -> laravel::Result<Redirect> {
    let mailer = outbox::mailer().await?;

    passwords
        .send_reset_link_with(&form.email, async |user, token| {
            mail::mailer(&mailer)
                .to(&user)
                .send_background(PasswordLink::new(&user, &token)?)
        })
        .await?;

    Ok(Redirect::back().with(
        "status",
        "Si un compte existe avec cette adresse, un lien vient d'être envoyé.",
    ))
}

#[laravel::auth::page(reset_password)]
pub async fn edit(Params(token): Params<String>, Query(ResetLink { email }): Query<ResetLink>) -> View {
    view("auth.reset-password", data! { token, email })
}

/// Choose a password from a reset link, or from the link of a new account.
pub async fn update(passwords: Passwords<User>, Valid(form): Valid<NewPassword>) -> laravel::Result<Redirect> {
    passwords.reset(&form.email, &form.token, &form.password).await?;

    Ok(redirect!(sessions::create).with("status", "Mot de passe enregistré, tu peux te connecter."))
}
