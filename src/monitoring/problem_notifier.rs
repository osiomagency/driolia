//! Sends alerts to the channels that asked for them.

use std::error::Error as StdError;

use futures_util::future::join_all;
use laravel::http::client::{self, PendingRequest};
use laravel::mail;
use laravel::model::update;
use laravel::prelude::*;
use serde_json::{Value, json};

use crate::mail::alert::AlertMail;
use crate::mail::outbox;
use crate::models::{ChannelType, Monitor, NotificationChannel, Problem, Server, Severity, Source};
use crate::monitoring::alert_message::AlertMessage;

const TIMEOUT_SECONDS: i64 = 6;
const MAX_BODY_LENGTH: usize = 2_000;
const MAX_ERROR_LENGTH: usize = 300;

/// Whether at least one channel received the alert.
pub async fn opened(problem: &Problem) -> laravel::Result<bool> {
    broadcast(&message_about(problem).await?).await
}

pub async fn resolved(problem: &Problem) -> laravel::Result<()> {
    broadcast(&message_about(problem).await?).await?;

    Ok(())
}

/// Send one message to one channel and remember how it went. Returns whether the channel accepted it.
pub async fn send(channel: &mut NotificationChannel, message: &AlertMessage) -> laravel::Result<bool> {
    match deliver(channel, message).await {
        Ok(()) => {
            update!(channel {
                last_error: None,
                last_sent_at: laravel::now()
            })
            .await?;

            Ok(true)
        }
        Err(reason) => {
            let reason = without_secrets(channel, &reason).limit(MAX_ERROR_LENGTH);
            update!(channel { last_error: reason }).await?;

            Ok(false)
        }
    }
}

async fn message_about(problem: &Problem) -> laravel::Result<AlertMessage> {
    if let Some(server_id) = problem.server_id {
        let server = Server::find_or_fail(server_id).await?;

        return AlertMessage::about(problem, Source::Server(&server));
    }

    let monitor = Monitor::find_or_fail(problem.monitor_id.unwrap_or_default()).await?;

    AlertMessage::about(problem, Source::Monitor(&monitor))
}

/// The channels are called together, so one that does not answer does not delay the others.
pub async fn broadcast(message: &AlertMessage) -> laravel::Result<bool> {
    let mut channels = NotificationChannel::query()
        .filter(NotificationChannel::is_enabled.eq(true))
        .order_by(NotificationChannel::id)
        .get()
        .await?;
    channels.retain(|channel| message.severity >= channel.minimum_severity);

    let outcomes = join_all(channels.iter_mut().map(|channel| send(channel, message))).await;

    if outcomes.iter().any(|outcome| matches!(outcome, Ok(true))) {
        return Ok(true);
    }

    outcomes
        .into_iter()
        .collect::<laravel::Result<Vec<bool>>>()
        .map(|_| false)
}

/// Fails with the reason, in words.
async fn deliver(channel: &NotificationChannel, message: &AlertMessage) -> Result<(), String> {
    let target = channel.settings.target.as_str();
    let token = channel.settings.token.as_deref();

    match channel.kind {
        ChannelType::Email => send_email(target, message).await.map_err(|error| error.to_string()),
        ChannelType::Discord => post(target, None, discord_payload(message)).await,
        ChannelType::Slack => post(target, None, slack_payload(message)).await,
        ChannelType::Telegram => {
            let url = format!("https://api.telegram.org/bot{}/sendMessage", token.unwrap_or_default());

            post(&url, None, telegram_payload(message, target)).await
        }
        ChannelType::Ntfy => {
            let (server, topic) = target.rsplit_once('/').unwrap_or((target, ""));

            post(&format!("{server}/"), token, ntfy_payload(message, topic)).await
        }
        ChannelType::Webhook => post(target, token, webhook_payload(message)).await,
    }
}

async fn send_email(address: &str, message: &AlertMessage) -> laravel::Result<()> {
    let mailer = outbox::mailer().await?;

    mail::mailer(mailer).to(address).send(AlertMail::from(message)).await?;

    Ok(())
}

async fn post(url: &str, token: Option<&str>, payload: Value) -> Result<(), String> {
    let request: PendingRequest = client::post(url)
        .redact_url()
        .timeout(TIMEOUT_SECONDS.seconds())
        .accept_json()
        .json(payload)
        .ensure_successful();
    let request = match token {
        Some(token) => request.token(token),
        None => request,
    };

    request.await.map(|_| ()).map_err(|error| describe_failure(&error))
}

fn describe_failure(error: &client::Error) -> String {
    if let Some(response) = error.response() {
        return format!("La destination a répondu {}.", response.status().as_u16());
    }

    if error.is_timeout() {
        return "La destination n'a pas répondu à temps.".to_owned();
    }

    let mut cause: &dyn StdError = error;

    while let Some(source) = cause.source() {
        cause = source;
    }

    format!("La destination est injoignable : {cause}")
}

fn discord_payload(message: &AlertMessage) -> Value {
    json!({
        "username": laravel::config().app.name,
        "allowed_mentions": { "parse": [] },
        "embeds": [{
            "title": escape_markdown(&message.title, 250),
            "description": escape_markdown(&message.body, MAX_BODY_LENGTH),
            "url": message.url,
            "color": message.color(),
        }],
    })
}

/// The blocks are plain text, `text` is what notifications and compatible services show.
fn slack_payload(message: &AlertMessage) -> Value {
    let body = message.body.limit(MAX_BODY_LENGTH);
    let link = format!("<{}|Ouvrir le panel>", message.url);
    let plain = |text: &str| json!({ "type": "plain_text", "text": text, "emoji": false });

    let mut blocks = vec![json!({ "type": "header", "text": plain(&message.title.limit(140)) })];

    if !body.is_empty() {
        blocks.push(json!({ "type": "section", "text": plain(&body) }));
    }

    blocks.push(json!({ "type": "section", "text": { "type": "mrkdwn", "text": link } }));

    json!({
        "text": format!("{}\n{}\n{link}", escape_for_slack(&message.title), escape_for_slack(&body)),
        "blocks": blocks,
    })
}

/// Without a parse mode Telegram reads no markup, only mentions.
fn telegram_payload(message: &AlertMessage, chat_id: &str) -> Value {
    let title = without_mentions(&message.title);
    let body = without_mentions(&message.body.limit(MAX_BODY_LENGTH));

    json!({
        "chat_id": chat_id,
        "text": format!("{title}\n{body}\n{}", message.url),
        "link_preview_options": { "is_disabled": true },
    })
}

fn ntfy_payload(message: &AlertMessage, topic: &str) -> Value {
    let priority = match message.severity {
        _ if message.is_resolved => 3,
        Severity::Critical => 5,
        Severity::Warning => 4,
        Severity::Info => 3,
    };

    json!({
        "topic": topic,
        "title": message.title,
        "message": message.body,
        "click": message.url,
        "priority": priority,
    })
}

fn webhook_payload(message: &AlertMessage) -> Value {
    let mut payload = message.data.clone();
    payload["title"] = json!(message.title);
    payload["body"] = json!(message.body);

    payload
}

/// Discord refuses texts that are too long, so the limit counts the backslashes.
fn escape_markdown(text: &str, limit: usize) -> String {
    let mut escaped = String::new();
    let mut length = 0;

    for character in text.chars() {
        let is_markup = r"\*_~`|[]<>#".contains(character);
        length += if is_markup { 2 } else { 1 };

        if length > limit {
            escaped.push('…');

            break;
        }

        if is_markup {
            escaped.push('\\');
        }

        escaped.push(character);
    }

    escaped
}

fn escape_for_slack(text: &str) -> String {
    without_mentions(text)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// An invisible character after each "@" keeps it from naming anybody.
fn without_mentions(text: &str) -> String {
    text.replace('@', "@\u{2060}")
}

/// The reason of a failure may repeat the URL or the token it was about.
fn without_secrets(channel: &NotificationChannel, reason: &str) -> String {
    let target = (channel.kind != ChannelType::Email).then_some(&channel.settings.target);

    [channel.settings.token.as_ref(), target]
        .into_iter()
        .flatten()
        .filter(|secret| !secret.is_empty())
        .fold(reason.to_owned(), |reason, secret| reason.replace(secret.as_str(), "…"))
}
