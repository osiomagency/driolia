//! Which mailer sends what the panel writes: the server of the settings page, or the one of the `.env`.

use crate::models::MailSettings;

/// Reads its server in the database at each send, see `SmtpTransport`.
pub const PANEL_MAILER: &str = "panel";

/// `mail::mailer(outbox::mailer().await?).to(…)`, instead of `mail::to(…)`.
pub async fn mailer() -> laravel::Result<String> {
    if MailSettings::current().await?.is_some() {
        return Ok(PANEL_MAILER.to_owned());
    }

    Ok(laravel::config().mail.default.clone())
}

/// Whether e-mails leave the panel, instead of ending up in its log.
pub async fn is_configured() -> laravel::Result<bool> {
    Ok(env_mailer_sends() || MailSettings::current().await?.is_some())
}

/// Whether the `.env` alone is enough to send e-mails.
pub fn env_mailer_sends() -> bool {
    let mail = &laravel::config().mail;

    mail.mailers
        .get(&mail.default)
        .is_some_and(|mailer| mailer.driver() != "log")
}
