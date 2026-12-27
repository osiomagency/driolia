use laravel::http::{Sender, Streamed};
use laravel::prelude::*;
use laravel::task;
use serde_json::json;
use tokio::sync::mpsc::{self, UnboundedReceiver};

use crate::models::{Server, User};
use crate::services::command_guard::CommandLimits;
use crate::services::server_commander;
use crate::support::rights::Rights;

/// Separates the command output from the JSON summary that ends the stream.
pub const SUMMARY_SEPARATOR: char = '\u{1e}';

/// The most output, in bytes, that waits for a browser slower than the server.
const MAX_WAITING_BYTES: usize = 2_000_000;

const SKIPPED_NOTICE: &str = "\n… (sortie tronquée)\n";

#[laravel::input]
#[validate(authenticated)]
pub struct RunCommand {
    #[validate(
        required.message("Indique la commande à exécuter."),
        max_length(4000).message("La commande ne peut pas dépasser 4000 caractères."),
    )]
    pub command: String,
}

/// Run a command on the server and stream its output as it arrives.
///
/// The stream ends with a record separator followed by a JSON summary: the exit code, the
/// duration, or the reason the server could not be reached.
pub async fn store(
    server: Server,
    Authenticated(user): Authenticated<User>,
    rights: Rights,
    Valid(input): Valid<RunCommand>,
) -> Streamed {
    stream(server, user, input.command, rights.command_limits())
}

pub(super) fn stream(server: Server, user: User, command: String, limits: CommandLimits) -> Streamed {
    // In the background, so that the command is still recorded when the browser leaves before it ends.
    Streamed::channel(async move |client| task::background(run(server, user, command, limits, client)))
        .with_header("cache-control", "no-cache, no-store")
}

async fn run(
    server: Server,
    user: User,
    command: String,
    limits: CommandLimits,
    client: Sender,
) -> laravel::Result<()> {
    let (output, received) = mpsc::unbounded_channel();
    let (result, ()) = task::join!(
        server_commander::run_written(&server, &user, &command, &limits, output),
        relay(received, &client),
    );

    let summary = match result? {
        Ok(result) => json!({
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "duration_ms": result.duration_ms,
        }),
        Err(error) => json!({ "error": error.to_string() }),
    };

    // Fails when the browser left, which is not a problem: the command is recorded.
    let _ = client.send(format!("{SUMMARY_SEPARATOR}{summary}")).await;

    Ok(())
}

/// Pass the output on to the browser, until the command ends or the browser leaves.
async fn relay(mut output: UnboundedReceiver<String>, client: &Sender) {
    let mut waiting = String::new();

    while let Some(text) = output.recv().await {
        hold(&mut waiting, &text);

        while !waiting.is_empty() {
            let sending = client.send(std::mem::take(&mut waiting));
            tokio::pin!(sending);

            let sent = loop {
                tokio::select! {
                    sent = &mut sending => break sent,
                    Some(text) = output.recv() => hold(&mut waiting, &text),
                }
            };

            if sent.is_err() {
                return;
            }
        }
    }
}

/// The command never waits for the browser: what does not fit is skipped, and said to be.
fn hold(waiting: &mut String, text: &str) {
    if waiting.len() < MAX_WAITING_BYTES {
        // The separator would pass the rest of the output off as the summary.
        waiting.extend(text.chars().filter(|character| *character != SUMMARY_SEPARATOR));
    } else if !waiting.ends_with(SKIPPED_NOTICE) {
        waiting.push_str(SKIPPED_NOTICE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_that_waits_for_the_browser_is_bounded() {
        let mut waiting = String::new();
        let text = "x".repeat(1_000_000);

        for _ in 0..10 {
            hold(&mut waiting, &text);
        }

        assert_eq!(waiting.len(), MAX_WAITING_BYTES + SKIPPED_NOTICE.len());
        assert!(waiting.ends_with(SKIPPED_NOTICE));
    }
}
