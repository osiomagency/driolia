use std::time::{Duration, Instant};

use async_trait::async_trait;
use laravel::db;
use laravel::model::create;
use laravel::prelude::*;
use laravel::time::Timestamp;
use tokio::sync::mpsc::UnboundedSender;
use tokio::time;

use crate::config::panel::Panel;
use crate::models::{AgentJob, AgentJobOutput, AgentJobState, Server};
use crate::services::agent::{jobs, silence};
use crate::services::ssh::{CommandResult, ServerConnectionError, ServerConnector, Stream, Transcript};

/// How often the database is asked for news of a command, while it prints something and once it is quiet.
const FAST_PACE: Duration = Duration::from_millis(250);
const SLOW_PACE: Duration = Duration::from_secs(1);

/// How long a command is followed at the fast pace after its last news.
const LIVELY: Duration = Duration::from_secs(5);

/// How long a command started by a person or a schedule waits for the agent to take it. The agent
/// may be busy with others.
const PATIENCE: Duration = Duration::from_secs(30);

/// Hands the commands to the agent of the server, and waits for their result.
pub struct AgentConnector;

#[async_trait]
impl ServerConnector for AgentConnector {
    async fn run(
        &self,
        server: &Server,
        command: &str,
        output: Option<UnboundedSender<String>>,
        timeout: Option<Duration>,
    ) -> Result<CommandResult, ServerConnectionError> {
        relay(server, command, output, timeout).await.unwrap_or_else(|error| {
            laravel::report(error);

            Err(ServerConnectionError::Failed(format!(
                "Le panel n'a pas pu transmettre la commande à l'agent de {}.",
                server.name
            )))
        })
    }
}

/// The outer error is a failure of the panel.
async fn relay(
    server: &Server,
    command: &str,
    output: Option<UnboundedSender<String>>,
    timeout: Option<Duration>,
) -> laravel::Result<Result<CommandResult, ServerConnectionError>> {
    if !server.connection.accepts_commands() {
        return Ok(Err(ServerConnectionError::Failed(format!(
            "{} n'envoie que ses métriques : son agent refuse toute commande.",
            server.name
        ))));
    }

    if let Some(reason) = silence(server).await? {
        return Ok(Err(ServerConnectionError::Failed(reason)));
    }

    let config = laravel::config().section::<Panel>().clone();
    let is_long = timeout.is_none();
    let timeout = timeout.unwrap_or(config.ssh_command_timeout.into());
    let patience = if is_long {
        PATIENCE
    } else {
        config.ssh_connect_timeout.into()
    };

    let job = create!(AgentJob {
        server_id: server.id,
        command,
        is_long,
        timeout_seconds: timeout.as_secs().max(1) as i64,
        expires_at: laravel::now().timestamp() + patience,
    })
    .await?;
    let result = follow(server, job.id, Transcript::new(output)).await;

    AgentJob::query().filter(AgentJob::id.eq(job.id)).delete().await?;

    result
}

#[derive(db::FromRow)]
struct Progress {
    state: AgentJobState,
    exit_code: Option<i64>,
    timed_out: bool,
    expires_at: Timestamp,
    reported_at: Option<Timestamp>,
}

async fn follow(
    server: &Server,
    job_id: i64,
    mut transcript: Transcript,
) -> laravel::Result<Result<CommandResult, ServerConnectionError>> {
    let started_at = Instant::now();
    let mut last_news = Instant::now();
    let mut last_piece = 0;

    loop {
        let progress: Option<Progress> = db::table("agent_jobs")
            .select(["state", "exit_code", "timed_out", "expires_at", "reported_at"])
            .filter(db::col("id").eq(job_id))
            .first()
            .await?;
        let Some(progress) = progress else {
            return Ok(Err(ServerConnectionError::Failed(format!(
                "La commande a été abandonnée : la connexion de {} a changé.",
                server.name
            ))));
        };

        if progress.state != AgentJobState::Waiting {
            for piece in new_pieces(job_id, last_piece).await? {
                last_piece = piece.id;
                last_news = Instant::now();
                transcript.receive(Stream::Output, &piece.content);
            }
        }

        let now = laravel::now().timestamp();
        let has_expired = progress.expires_at <= now;
        let ended = |timed_out: bool, transcript: Transcript| CommandResult {
            output: transcript.finish(),
            exit_code: progress.exit_code,
            timed_out,
            duration_ms: i64::try_from(started_at.elapsed().as_millis()).unwrap_or(i64::MAX),
        };

        match progress.state {
            AgentJobState::Done => return Ok(Ok(ended(progress.timed_out, transcript))),
            // Withdrawn first: the agent may be taking it at this very moment.
            AgentJobState::Waiting if has_expired => {
                if withdraw(job_id).await? {
                    return Ok(Err(ServerConnectionError::NoAnswer(format!(
                        "L'agent de {} n'a pas pris la commande à temps.",
                        server.name
                    ))));
                }
            }
            AgentJobState::Running if has_expired => return Ok(Ok(ended(true, transcript))),
            AgentJobState::Running if is_lost(&progress, now) => {
                return Ok(Err(ServerConnectionError::NoAnswer(format!(
                    "L'agent de {} ne donne plus de nouvelles de la commande : elle tourne peut-être encore.",
                    server.name
                ))));
            }
            _ => {}
        }

        time::sleep(if last_news.elapsed() < LIVELY {
            FAST_PACE
        } else {
            SLOW_PACE
        })
        .await;
    }
}

async fn new_pieces(job_id: i64, last_piece: i64) -> laravel::Result<Vec<AgentJobOutput>> {
    AgentJobOutput::query()
        .filter(AgentJobOutput::agent_job_id.eq(job_id))
        .filter(AgentJobOutput::id.gt(last_piece))
        .order_by(AgentJobOutput::id)
        .get()
        .await
}

/// Take back a command the agent did not take. False when it just did.
async fn withdraw(job_id: i64) -> laravel::Result<bool> {
    let withdrawn = AgentJob::query()
        .filter(AgentJob::id.eq(job_id))
        .filter(AgentJob::state.eq(AgentJobState::Waiting))
        .delete()
        .await?;

    Ok(withdrawn == 1)
}

fn is_lost(progress: &Progress, now: Timestamp) -> bool {
    progress
        .reported_at
        .is_none_or(|reported_at| reported_at < now - jobs::MAX_SILENCE_SECONDS.seconds())
}
