use laravel::mail::Mailable;
use laravel::prelude::*;

use crate::http::handlers::passwords;
use crate::models::User;

/// The link that lets the owner of an account choose a password. It works once, for an hour.
#[derive(Debug, Mailable)]
#[mail(subject = "Choisis un nouveau mot de passe")]
pub struct PasswordLink {
    pub url: String,
}

impl PasswordLink {
    pub fn new(user: &User, token: &str) -> laravel::Result<Self> {
        let url = route!(passwords::edit, token = token, email = &user.email)?;

        Ok(Self { url })
    }
}

/// Whether e-mails leave the panel, instead of ending up in its log.
pub fn mail_is_configured() -> bool {
    let mail = &laravel::config().mail;

    mail.mailers
        .get(&mail.default)
        .is_some_and(|mailer| mailer.driver() != "log")
}
