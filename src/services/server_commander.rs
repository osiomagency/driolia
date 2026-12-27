//! Runs commands on behalf of a person, or at a scheduled time, and keeps a record of each of them.

use laravel::model::{create, update};
use tokio::sync::mpsc::UnboundedSender;

use crate::models::{CommandLog, ScheduledCommand, Server, User};
use crate::services::ssh::{CommandResult, ServerConnectionError, ServerConnector};

/// The outer error is a failure of the panel, the inner one a server that cannot be reached.
pub async fn run(
    server: &Server,
    user: Option<&User>,
    command: &str,
    output: Option<UnboundedSender<String>>,
) -> laravel::Result<Result<CommandResult, ServerConnectionError>> {
    let log = create!(CommandLog {
        server_id: server.id,
        user_id: user.map(|user| user.id),
        command
    })
    .await?;

    execute(server, log, output).await
}

/// Run a command at the time it was scheduled for.
pub async fn run_scheduled(
    server: &Server,
    scheduled: &ScheduledCommand,
) -> laravel::Result<Result<CommandResult, ServerConnectionError>> {
    let log = create!(CommandLog {
        server_id: server.id,
        user_id: scheduled.user_id,
        scheduled_command_id: scheduled.id,
        command: &scheduled.command
    })
    .await?;

    execute(server, log, None).await
}

/// Run what the log says, and write there how it went.
async fn execute(
    server: &Server,
    mut log: CommandLog,
    output: Option<UnboundedSender<String>>,
) -> laravel::Result<Result<CommandResult, ServerConnectionError>> {
    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let result = match connector.run(server, &log.command, output, None).await {
        Ok(result) => result,
        Err(error) => {
            update!(log {
                output: error.to_string()
            })
            .await?;

            return Ok(Err(error));
        }
    };

    update!(log {
        exit_code: result.exit_code,
        timed_out: result.timed_out,
        duration_ms: result.duration_ms,
        output: truncated(&result.output),
    })
    .await?;

    Ok(Ok(result))
}

/// Prefix a command that needs root with sudo when the panel does not log in as root.
pub fn privileged(server: &Server, command: &str) -> String {
    if server.needs_sudo() {
        format!("sudo -n {command}")
    } else {
        command.to_owned()
    }
}

fn truncated(output: &str) -> String {
    match output.char_indices().nth(CommandLog::MAX_OUTPUT_LENGTH) {
        Some((end, _)) => format!("{}\n… (sortie tronquée)", &output[..end]),
        None => output.to_owned(),
    }
}
