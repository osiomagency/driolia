//! The server that sends the e-mails of the panel.

use laravel::auth::Authenticated;
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::validation::invalid;
use laravel::view::View;

use crate::mail::outbox;
use crate::models::{AccessEventKind, MailSettings, PanelUpdates, SmtpEncryption, User};
use crate::services::{access_log, panel_updates};
use crate::support::visit::Visit;

#[laravel::input]
#[validate(authenticated)]
pub struct MailForm {
    #[validate(
        required.message("Indique l'adresse du serveur."),
        max_length(255).message("L'adresse du serveur est trop longue."),
        regex(r"\A[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\z")
            .message("Mets seulement le nom du serveur, comme smtp.exemple.fr."),
    )]
    host: String,
    #[validate(
        required.message("Indique le port."),
        between(1, 65535).message("Le port est un nombre entre 1 et 65535."),
        invalid = "Le port est un nombre entre 1 et 65535.",
    )]
    port: i64,
    #[validate(required.message("Choisis un chiffrement."), invalid = "Choisis un chiffrement.")]
    encryption: SmtpEncryption,
    #[validate(max_length(255).message("L'identifiant est trop long."))]
    username: Option<String>,
    #[validate(max_length(1000).message("Le mot de passe est trop long."))]
    password: Option<String>,
    #[validate(
        required.message("Indique l'adresse de l'expéditeur."),
        max_length(255).message("L'adresse de l'expéditeur est trop longue."),
        email.message("Cette adresse e-mail n'est pas valide."),
    )]
    from_address: String,
    #[validate(
        required.message("Indique le nom de l'expéditeur."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    from_name: String,
}

pub async fn edit(Authenticated(user): Authenticated<User>) -> laravel::Result<View> {
    let settings = MailSettings::current().await?;
    let updates = PanelUpdates::current().await?;

    Ok(view(
        "settings.mail",
        data! {
            has_password => settings.as_ref().is_some_and(|settings| settings.password.is_some()),
            settings,
            encryptions => SmtpEncryption::ALL.map(|encryption| (encryption, encryption.label())),
            default_name => laravel::config().app.name.clone(),
            env_mailer_sends => outbox::env_mailer_sends(),
            can_test => outbox::is_configured().await?,
            own_address => user.email.clone(),
            installed_version => panel_updates::INSTALLED_VERSION,
            new_version => updates.as_ref().and_then(panel_updates::newer_version),
            updates,
        },
    ))
}

pub async fn update(
    Authenticated(user): Authenticated<User>,
    visit: Visit,
    Valid(form): Valid<MailForm>,
) -> laravel::Result<Redirect> {
    let before = MailSettings::current().await?;
    let is_encrypted = form.encryption != SmtpEncryption::None;
    let username = form.username.filter(|name| is_encrypted && !name.is_empty());
    let typed = form.password.filter(|password| !password.is_empty());
    let password = match (&username, typed) {
        (None, _) => None,
        (Some(_), Some(password)) => Some(password),
        (Some(name), None) => {
            let Some(before) = before.as_ref().filter(|before| before.password.is_some()) else {
                invalid!(password => "Indique le mot de passe qui va avec cet identifiant.");
            };

            // The password in place must not be sent to a server it was not typed for.
            if before.host != form.host || before.username.as_ref() != Some(name) {
                invalid!(password => "Retape le mot de passe : le serveur ou l'identifiant a changé.");
            }

            before.password.as_deref().cloned()
        }
    };

    if let Some(mut settings) = before {
        update!(settings {
            host: &form.host,
            port: form.port,
            encryption: form.encryption,
            username,
            password,
            from_address: form.from_address,
            from_name: form.from_name,
        })
        .await?;
    } else {
        create!(MailSettings {
            host: &form.host,
            port: form.port,
            encryption: form.encryption,
            username,
            password,
            from_address: form.from_address,
            from_name: form.from_name,
        })
        .await?;
    }

    let detail = format!("{}, port {}", form.host, form.port);
    access_log::write(&user, AccessEventKind::MailChanged, Some(&detail), &visit).await?;

    Ok(redirect!(edit).with(
        "status",
        "Serveur d'e-mails enregistré. Envoie un test pour vérifier qu'il fonctionne.",
    ))
}

/// Go back to what the `.env` says.
pub async fn destroy(Authenticated(user): Authenticated<User>, visit: Visit) -> laravel::Result<Redirect> {
    MailSettings::query().delete().await?;
    access_log::write(&user, AccessEventKind::MailChanged, Some("Réglages supprimés"), &visit).await?;

    Ok(redirect!(edit).with("status", "Serveur d'e-mails supprimé."))
}
