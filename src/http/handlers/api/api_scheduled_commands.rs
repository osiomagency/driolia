use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;

use super::List;
use crate::models::{Frequency, ScheduledCommand};
use crate::support::rights::Rights;

#[derive(Serialize)]
pub struct ScheduledItem {
    id: i64,
    name: String,
    command: String,
    /// None with no group either: every server.
    server_id: Option<i64>,
    server_group_id: Option<i64>,
    frequency: Frequency,
    time: String,
    /// From 1, Monday, to 7. Only for the weekly ones.
    weekday: Option<i64>,
    /// Only for the monthly ones.
    month_day: Option<i64>,
    is_enabled: bool,
    next_run_at: Option<Timestamp>,
    last_run_at: Option<Timestamp>,
}

pub async fn index(rights: Rights) -> laravel::Result<Json<List<ScheduledItem>>> {
    let commands = ScheduledCommand::query()
        .filter(rights.scheduled_commands())
        .order_by(ScheduledCommand::name)
        .get()
        .await?;

    Ok(List::json(commands.into_iter().map(|command| ScheduledItem {
        id: command.id,
        name: command.name,
        command: command.command,
        server_id: command.server_id,
        server_group_id: command.server_group_id,
        frequency: command.frequency,
        time: command.time,
        weekday: (command.frequency == Frequency::Weekly).then_some(command.weekday),
        month_day: (command.frequency == Frequency::Monthly).then_some(command.month_day),
        is_enabled: command.is_enabled,
        next_run_at: command.next_run_at,
        last_run_at: command.last_run_at,
    })))
}
