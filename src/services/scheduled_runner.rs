//! Runs the scheduled commands on their servers.

use laravel::model::update;
use laravel::stream::{self, StreamExt};
use laravel::task;

use crate::models::{ScheduledCommand, Server};
use crate::services::server_commander;

/// How many servers run the command at the same time.
const CONCURRENCY: usize = 8;

/// A command whose time passed while the panel was off waits for its next time:
/// what was meant for the night must not run in the middle of the day.
const MAX_LATENESS_SECONDS: i64 = 600;

/// The commands to run now. Each is claimed: two processes never run the same one.
pub async fn claim_due() -> laravel::Result<Vec<ScheduledCommand>> {
    let now = laravel::now().timestamp();
    let due = ScheduledCommand::query()
        .filter(ScheduledCommand::is_enabled.eq(true))
        .filter(ScheduledCommand::next_run_at.le(now))
        .order_by(ScheduledCommand::id)
        .get()
        .await?;
    let mut claimed = Vec::new();

    for command in due {
        let Some(due_at) = command.next_run_at else {
            continue;
        };
        let next = command.schedule().next_after(now)?;
        let updated = update!(
            ScheduledCommand::query()
                .filter(ScheduledCommand::id.eq(command.id))
                .filter(ScheduledCommand::next_run_at.eq(due_at))
            { next_run_at: next }
        )
        .await?;

        if updated == 1 && now.as_second() - due_at.as_second() <= MAX_LATENESS_SECONDS {
            claimed.push(command);
        }
    }

    Ok(claimed)
}

/// Run it on these servers. One that cannot be reached is recorded as such and never stops the others.
pub async fn run(mut command: ScheduledCommand, servers: Vec<Server>) -> laravel::Result<()> {
    update!(command {
        last_run_at: laravel::now()
    })
    .await?;

    let command = &command;
    let runs = servers.into_iter().map(|server| {
        let command = command.clone();

        task::spawn(async move { server_commander::run_scheduled(&server, &command).await })
    });
    let mut outcomes = stream::iter(runs).buffer_unordered(CONCURRENCY);

    while let Some(outcome) = outcomes.next().await {
        if let Err(error) = outcome.map_err(laravel::Error::from).flatten() {
            laravel::report(error);
        }
    }

    Ok(())
}
