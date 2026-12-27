use laravel::prelude::*;
use laravel::task;
use laravel::validation::InvalidInput;

use crate::http::handlers::scheduled_commands;
use crate::models::ScheduledCommand;
use crate::services::scheduled_runner;

/// Run a scheduled command now, without waiting for its time.
pub async fn store(command: ScheduledCommand) -> laravel::Result<Redirect> {
    let servers = command.targets().await?;
    let redirect = redirect!(scheduled_commands::edit, &command);

    if servers.is_empty() {
        let mut errors = InvalidInput::new();
        errors.add("connection", "Aucun serveur connecté sur lequel la lancer.");

        return Ok(redirect.with_errors(errors));
    }

    let count = servers.len();
    let status = format!(
        "« {} » est lancée sur {count} serveur{}. Recharge la page pour voir les résultats.",
        command.name,
        if count > 1 { "s" } else { "" }
    );

    task::background(scheduled_runner::run(command, servers))?;

    Ok(redirect.with("status", status))
}
