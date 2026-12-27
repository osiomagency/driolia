use laravel::crypt::Encrypted;
use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::Severity;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum ChannelType {
    Email,
    Discord,
    Slack,
    Telegram,
    Ntfy,
    Webhook,
}

impl ChannelType {
    pub const ALL: [Self; 6] = [
        Self::Email,
        Self::Discord,
        Self::Slack,
        Self::Telegram,
        Self::Ntfy,
        Self::Webhook,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Email => "E-mail",
            Self::Discord => "Discord",
            Self::Slack => "Slack",
            Self::Telegram => "Telegram",
            Self::Ntfy => "ntfy",
            Self::Webhook => "Webhook (JSON)",
        }
    }

    pub fn takes_token(self) -> bool {
        matches!(self, Self::Telegram | Self::Ntfy | Self::Webhook)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, laravel::db::Json)]
pub struct ChannelSettings {
    /// The address, URL or conversation the alerts are sent to.
    pub target: String,
    /// The token of the Telegram bot, or the one that ntfy or the webhook asks for.
    #[serde(default)]
    pub token: Option<String>,
}

/// Where the panel sends its alerts.
#[model]
pub struct NotificationChannel {
    pub id: i64,
    pub name: String,
    #[column("type")]
    #[serde(rename = "type")]
    pub kind: ChannelType,
    #[serde(skip)]
    pub settings: Encrypted<ChannelSettings>,
    pub minimum_severity: Severity,
    #[default]
    pub is_enabled: bool,
    pub last_sent_at: Option<Timestamp>,
    pub last_error: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl NotificationChannel {
    /// The destination without what would let someone else write to it.
    pub fn masked_target(&self) -> String {
        match self.kind {
            ChannelType::Email | ChannelType::Telegram => self.settings.target.clone(),
            _ => url::Url::parse(&self.settings.target)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
                .unwrap_or_default(),
        }
    }
}

#[factory(NotificationChannel)]
pub struct NotificationChannelFactory;

impl NotificationChannelFactory {
    /// A JSON webhook that wants everything.
    fn definition(_fake: &mut Faker) -> impl IntoCreate<NotificationChannel> {
        let settings = ChannelSettings {
            target: "https://hooks.example.com/alerts".into(),
            token: None,
        };

        create!(NotificationChannel {
            name: "Équipe",
            kind: ChannelType::Webhook,
            settings,
            minimum_severity: Severity::Info,
        })
    }
}
