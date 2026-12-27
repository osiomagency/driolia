//! Sends the e-mails of the panel through the server of the settings page.

use std::error::Error as StdError;
use std::time::Duration;

use laravel::mail::{Address, Email, SentMessage, Transport};
use laravel::queue::Refused;
use lettre::message::{Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use tokio::time::timeout;

use crate::models::{MailSettings, SmtpEncryption};
use crate::services::panel_access;
use crate::support::network_errors;

/// For the whole exchange. Somebody may be looking at the page that waits for it.
const TIMEOUT: Duration = Duration::from_secs(15);

const NO_ANSWER: &str = "Le serveur d'e-mails ne répond pas. Vérifie son adresse, le port et le chiffrement. Beaucoup \
                         d'hébergeurs bloquent aussi ces ports : demande au tien.";

const WRONG_ENCRYPTION: &str = "Le chiffrement choisi ne va pas avec ce port. D'habitude, c'est STARTTLS sur le port 587 et TLS sur le \
                                465.";

/// Reads the settings at each send, so that a change needs no restart.
pub struct SmtpTransport;

impl Transport for SmtpTransport {
    async fn send(&self, email: &Email) -> laravel::Result<SentMessage> {
        let settings = MailSettings::current()
            .await?
            .ok_or_else(|| Refused::new("Aucun serveur d'e-mails n'est réglé."))?;
        let id = format!("<{}@{}>", email.id(), domain_of(&settings.from_address));
        let message = message(email, &settings, &id)?;
        let mailer = connection(&settings)?;

        match timeout(TIMEOUT, mailer.send(message)).await {
            Ok(Ok(_)) => Ok(SentMessage::new(id)),
            Ok(Err(error)) if error.is_permanent() => Err(Refused::new(describe(&error)).into()),
            Ok(Err(error)) => Err(laravel::Error::msg(describe(&error))),
            Err(_) => Err(laravel::Error::msg(NO_ANSWER)),
        }
    }
}

fn connection(settings: &MailSettings) -> laravel::Result<AsyncSmtpTransport<Tokio1Executor>> {
    let tls = match settings.encryption {
        SmtpEncryption::Starttls => Tls::Required(TlsParameters::new(settings.host.clone())?),
        SmtpEncryption::Tls => Tls::Wrapper(TlsParameters::new(settings.host.clone())?),
        SmtpEncryption::None => Tls::None,
    };
    let mailer = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&settings.host)
        .port(u16::try_from(settings.port)?)
        .tls(tls)
        .hello_name(hello_name())
        .timeout(Some(TIMEOUT));

    Ok(match (&settings.username, &settings.password) {
        (Some(username), Some(password)) => {
            mailer.credentials(Credentials::new(username.clone(), String::clone(password)))
        }
        _ => mailer,
    }
    .build())
}

/// Some servers turn away a client that does not name itself.
fn hello_name() -> ClientId {
    let host = panel_access::own_host();

    match host.parse() {
        Ok(ip) => ClientId::Ipv4(ip),
        Err(_) if host.is_empty() || host.starts_with('[') => ClientId::default(),
        Err(_) => ClientId::Domain(host),
    }
}

/// The sender is the one of the settings: most servers refuse the others.
fn message(email: &Email, settings: &MailSettings, id: &str) -> laravel::Result<Message> {
    let sender = Mailbox::new(Some(settings.from_name.clone()), settings.from_address.parse()?);
    let mut message = Message::builder()
        .message_id(Some(id.to_owned()))
        .from(sender)
        .subject(email.subject());

    for address in email.to() {
        message = message.to(mailbox(address)?);
    }

    for address in email.cc() {
        message = message.cc(mailbox(address)?);
    }

    for address in email.bcc() {
        message = message.bcc(mailbox(address)?);
    }

    for address in email.reply_to() {
        message = message.reply_to(mailbox(address)?);
    }

    let text = email.text().unwrap_or_default().to_owned();

    Ok(match email.html() {
        Some(html) => message.multipart(MultiPart::alternative_plain_html(text, html.to_owned()))?,
        None => message.singlepart(SinglePart::plain(text))?,
    })
}

fn mailbox(address: &Address) -> laravel::Result<Mailbox> {
    Ok(Mailbox::new(
        address.name().map(str::to_owned),
        address.email().parse()?,
    ))
}

fn domain_of(address: &str) -> &str {
    address.rsplit_once('@').map_or("localhost", |(_, domain)| domain)
}

fn describe(error: &smtp::Error) -> String {
    let answer = error.source().map(ToString::to_string).unwrap_or_default();

    match error.status().map(|code| code.to_string()).as_deref() {
        Some("530") => "Le serveur d'e-mails demande un identifiant et un mot de passe.".to_owned(),
        Some("534" | "535") => {
            format!("Le serveur d'e-mails refuse l'identifiant ou le mot de passe : {answer}")
        }
        Some(code) => format!("Le serveur d'e-mails a répondu {code} : {answer}"),
        None if error.is_timeout() => NO_ANSWER.to_owned(),
        None if error.is_client() && answer.contains("STARTTLS") => {
            "Ce serveur ne propose pas STARTTLS sur ce port. Essaie TLS, ou un autre port.".to_owned()
        }
        None if error.is_client() && answer.contains("authentication") => {
            "Ce serveur ne propose pas de connexion avec un mot de passe sur ce port.".to_owned()
        }
        None if error.is_response() => WRONG_ENCRYPTION.to_owned(),
        None => match network_errors::describe(error) {
            // What rustls says of a server that answers in clear.
            reason if reason.contains("corrupt message") => WRONG_ENCRYPTION.to_owned(),
            reason => format!("Envoi impossible : {reason}"),
        },
    }
}
