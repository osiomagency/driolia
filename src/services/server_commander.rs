//! Runs commands on behalf of a person, or at a scheduled time, and keeps a record of each of them.

use laravel::model::{create, update};
use tokio::sync::mpsc::UnboundedSender;

use crate::models::{CommandLog, ScheduledCommand, Server, User};
use crate::services::command_guard::CommandLimits;
use crate::services::ssh::{CommandResult, ServerConnectionError, ServerConnector};

/// Run a command of the panel itself, with all its rights. The outer error is a failure of the panel, the inner one a server that cannot be reached.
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

    execute(server, log, &CommandLimits::default(), output).await
}

/// Run the command that somebody wrote, within the limits of their role.
pub async fn run_written(
    server: &Server,
    user: &User,
    command: &str,
    limits: &CommandLimits,
    output: UnboundedSender<String>,
) -> laravel::Result<Result<CommandResult, ServerConnectionError>> {
    let log = create!(CommandLog {
        server_id: server.id,
        user_id: user.id,
        command
    })
    .await?;

    execute(server, log, limits, Some(output)).await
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

    execute(server, log, &scheduled.limits(), None).await
}

/// Run what the log says, and write there how it went.
async fn execute(
    server: &Server,
    mut log: CommandLog,
    limits: &CommandLimits,
    output: Option<UnboundedSender<String>>,
) -> laravel::Result<Result<CommandResult, ServerConnectionError>> {
    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let command = limits.command(server, &log.command);
    let result = match connector.run(server, &command, output, None).await {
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
