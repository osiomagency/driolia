use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;

use super::{List, Targets};
use crate::models::{Frequency, ScheduledCommand};
use crate::support::rights::Rights;

#[derive(Serialize)]
pub struct ScheduledItem {
    id: i64,
    name: String,
    command: String,
    #[serde(flatten)]
    targets: Targets,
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
        targets: Targets::of(&command.scope),
        frequency: command.frequency,
        time: command.time,
        weekday: (command.frequency == Frequency::Weekly).then_some(command.weekday),
        month_day: (command.frequency == Frequency::Monthly).then_some(command.month_day),
        is_enabled: command.is_enabled,
        next_run_at: command.next_run_at,
        last_run_at: command.last_run_at,
    })))
}
