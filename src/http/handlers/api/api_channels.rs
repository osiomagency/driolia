use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;

use super::List;
use crate::models::{ChannelType, NotificationChannel, Severity};

#[derive(Serialize)]
pub struct ChannelItem {
    id: i64,
    name: String,
    #[serde(rename = "type")]
    kind: ChannelType,
    /// Without what would let someone else write to it.
    target: String,
    minimum_severity: Severity,
    is_enabled: bool,
    last_sent_at: Option<Timestamp>,
    last_error: Option<String>,
}

pub async fn index() -> laravel::Result<Json<List<ChannelItem>>> {
    let channels = NotificationChannel::query()
        .order_by(NotificationChannel::name)
        .get()
        .await?;

    Ok(List::json(channels.into_iter().map(|channel| ChannelItem {
        id: channel.id,
        target: channel.masked_target(),
        name: channel.name,
        kind: channel.kind,
        minimum_severity: channel.minimum_severity,
        is_enabled: channel.is_enabled,
        last_sent_at: channel.last_sent_at,
        last_error: channel.last_error,
    })))
}
