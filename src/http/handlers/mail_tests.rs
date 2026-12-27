use laravel::mail;
use laravel::prelude::*;
use laravel::str::Str;
use laravel::validation::invalid;

use crate::http::handlers::mail_settings;
use crate::mail::alert::AlertMail;
use crate::mail::outbox;

const MAX_ERROR_LENGTH: usize = 500;

#[laravel::input]
#[validate(authenticated)]
pub struct TestForm {
    #[validate(
        required.message("Indique qui reçoit le test."),
        email.message("Cette adresse e-mail n'est pas valide."),
    )]
    recipient: String,
}

pub async fn store(Valid(form): Valid<TestForm>) -> laravel::Result<Redirect> {
    if !outbox::is_configured().await? {
        invalid!(recipient => "Enregistre d'abord un serveur d'e-mails.");
    }

    let message = AlertMail {
        title: "Test du serveur d'e-mails".to_owned(),
        body: "Si tu lis ce message, le panel sait envoyer des e-mails.".to_owned(),
        url: route!(mail_settings::edit)?,
    };
    let sent = mail::mailer(outbox::mailer().await?)
        .to(form.recipient.as_str())
        .send(message)
        .await;

    if let Err(error) = sent {
        invalid!(recipient => error.to_string().limit(MAX_ERROR_LENGTH));
    }

    Ok(redirect!(mail_settings::edit).with(
        "status",
        format!(
            "Test envoyé à {}. S'il n'arrive pas, regarde dans les indésirables.",
            form.recipient
        ),
    ))
}
