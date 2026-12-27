use laravel::crypt::Encrypted;
use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum SmtpEncryption {
    /// Starts in clear, and goes no further when the server refuses to encrypt.
    Starttls,
    /// Encrypted from the first byte.
    Tls,
    /// For a relay on the same machine or network. No password ever travels that way.
    None,
}

impl SmtpEncryption {
    pub const ALL: [Self; 3] = [Self::Starttls, Self::Tls, Self::None];

    pub fn label(self) -> &'static str {
        match self {
            Self::Starttls => "STARTTLS (souvent le port 587)",
            Self::Tls => "TLS (souvent le port 465)",
            Self::None => "Aucun (relais local, souvent le port 25)",
        }
    }
}

/// The server that sends the e-mails of the panel: a single row, missing while the `.env` decides.
#[model(table = "mail_settings")]
pub struct MailSettings {
    pub id: i64,
    pub host: String,
    pub port: i64,
    pub encryption: SmtpEncryption,
    /// None when the server asks nobody who they are.
    pub username: Option<String>,
    #[serde(skip)]
    pub password: Option<Encrypted<String>>,
    pub from_address: String,
    pub from_name: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl MailSettings {
    pub async fn current() -> laravel::Result<Option<Self>> {
        Self::query().order_by(Self::id).first().await
    }
}

#[factory(MailSettings)]
pub struct MailSettingsFactory;

impl MailSettingsFactory {
    /// A relay that asks for nothing.
    fn definition(_fake: &mut Faker) -> impl IntoCreate<MailSettings> {
        create!(MailSettings {
            host: "smtp.example.com",
            port: 25,
            encryption: SmtpEncryption::None,
            from_address: "panel@example.com",
            from_name: "Driolia",
        })
    }
}
