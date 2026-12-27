use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{Rule, Rules, ValidRequest};
use laravel::view::View;
use serde::Serialize;

use crate::models::{ChannelSettings, ChannelType, NotificationChannel, Severity};

#[laravel::input]
#[validate(authenticated, rules = Self::rules)]
pub struct ChannelForm {
    #[validate(
        required.message("Donne un nom à ce canal."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    name: String,
    #[serde(rename = "type")]
    #[validate(required.message("Choisis un type de canal."), invalid = "Choisis un type de canal.")]
    kind: ChannelType,
    #[validate(
        required.message("Indique où envoyer les alertes."),
        max_length(2048).message("La destination est trop longue."),
    )]
    target: String,
    #[validate(max_length(500).message("Le jeton est trop long."))]
    token: Option<String>,
    #[validate(required.message("Choisis une gravité."), invalid = "Choisis une gravité.")]
    minimum_severity: Severity,
}

impl ChannelForm {
    async fn rules(&self, _request: &Request, rules: Rules) -> laravel::Result<Rules> {
        let must_be_https = "L'URL doit commencer par https://.";
        let target = match self.kind {
            ChannelType::Email => Rule::email().message("Cette adresse e-mail n'est pas valide."),
            ChannelType::Telegram => {
                Rule::regex(r"\A(-?\d+|@\w+)\z")?.message("Le chat_id est un nombre, ou @nom pour un canal public.")
            }
            ChannelType::Webhook | ChannelType::Ntfy => Rule::url(["http", "https"]).message(must_be_https),
            ChannelType::Discord | ChannelType::Slack => Rule::url(["https"]).message(must_be_https),
        };
        let rules = rules.field("target", [target]);

        if self.kind != ChannelType::Telegram {
            return Ok(rules);
        }

        Ok(rules.field(
            "token",
            [
                Rule::required().message("Telegram a besoin du jeton de ton bot, donné par @BotFather."),
                Rule::regex(r"\A\d+:[\w-]+\z")?.message("Le jeton du bot est de la forme 123456:ABC-DEF."),
            ],
        ))
    }
}

#[laravel::input]
#[validate(authenticated)]
pub struct ChannelSwitch {
    #[serde(default)]
    is_enabled: bool,
}

#[derive(Serialize)]
struct ChannelRow {
    id: i64,
    name: String,
    kind: ChannelType,
    masked_target: String,
    minimum_severity: Severity,
    is_enabled: bool,
    last_sent_at: Option<Timestamp>,
    last_error: Option<String>,
}

pub async fn index() -> laravel::Result<View> {
    let channels: Vec<_> = NotificationChannel::query()
        .order_by(NotificationChannel::name)
        .get()
        .await?
        .into_iter()
        .map(|channel| ChannelRow {
            id: channel.id,
            masked_target: channel.masked_target(),
            name: channel.name,
            kind: channel.kind,
            minimum_severity: channel.minimum_severity,
            is_enabled: channel.is_enabled,
            last_sent_at: channel.last_sent_at,
            last_error: channel.last_error,
        })
        .collect();
    let emails_go_nowhere = matches!(laravel::config().mail.default.as_str(), "log" | "array")
        && channels.iter().any(|channel| channel.kind == ChannelType::Email);
    let types = ChannelType::ALL.map(|kind| (kind, kind.label()));
    let severities = Severity::ALL.map(|severity| (severity, severity.label()));

    Ok(view(
        "alerts.channels",
        data! { channels, emails_go_nowhere, types, severities },
    ))
}

pub async fn store(Valid(input): Valid<ChannelForm>) -> laravel::Result<Redirect> {
    let settings = ChannelSettings {
        target: input.target,
        token: input.token.filter(|_| input.kind.takes_token()),
    };
    let channel = create!(NotificationChannel {
        name: input.name,
        kind: input.kind,
        settings,
        minimum_severity: input.minimum_severity,
    })
    .await?;

    Ok(redirect!(index).with(
        "status",
        format!(
            "Canal « {} » ajouté. Envoie un test pour vérifier qu'il fonctionne.",
            channel.name
        ),
    ))
}

/// Turn a channel on or off.
pub async fn update(input: ValidRequest<ChannelSwitch>) -> laravel::Result<Redirect> {
    let mut channel: NotificationChannel = input.request().model("channel").await?;
    update!(channel {
        is_enabled: input.is_enabled
    })
    .await?;

    let state = if channel.is_enabled { "activé" } else { "désactivé" };

    Ok(Redirect::back().with("status", format!("Canal « {} » {state}.", channel.name)))
}

pub async fn destroy(request: Request) -> laravel::Result<Redirect> {
    let channel: NotificationChannel = request.model("channel").await?;
    let status = format!("Canal « {} » supprimé.", channel.name);
    channel.delete().await?;

    Ok(Redirect::back().with("status", status))
}
