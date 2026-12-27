use std::time::{Duration, Instant};

use laravel::prelude::*;

use super::{caller, greeting, plain_text};
use crate::models::{Connection, Server, ServerAgent};
use crate::services::agent::jobs::{self, Ending};
use crate::services::agent::{Greeting, contact, update as agent_update};

/// How long an agent waits for a command before it asks again. Proxies often cut after 60 seconds.
const PATIENCE: Duration = Duration::from_secs(25);

/// How often a new command is looked for meanwhile. Reading a small table, so cheap.
const PACE: Duration = Duration::from_millis(500);

#[laravel::query]
pub struct Progress {
    position: i64,
    #[default]
    done: bool,
    #[default]
    timed_out: bool,
    exit_code: Option<i64>,
}

/// Give the agent its next command as soon as there is one, or 202 when a new version of itself waits for it.
pub async fn index(request: Request) -> laravel::Result<Response> {
    let agent = caller(&request)?;

    contact(&agent, greeting(&request)).await?;

    let started_at = Instant::now();
    let awaits_update = agent_update::awaits(&agent, greeting(&request));

    loop {
        // Asked again each time: the key may be revoked, or the connection changed, while the agent waits.
        if !is_entitled(&agent).await? {
            laravel::abort!(403, "Ce serveur n'est plus connecté par cet agent.");
        }

        if let Some(job) = jobs::take(&agent).await? {
            return Ok(plain_text(format!(
                "job {} {}\n{}",
                job.id, job.timeout_seconds, job.command
            )));
        }

        if awaits_update {
            return Ok(StatusCode::ACCEPTED.into_response());
        }

        if started_at.elapsed() >= PATIENCE {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }

        tokio::time::sleep(PACE).await;
    }
}

/// Receive a piece of what a command prints and, at the end, how it went.
pub async fn update(
    Params(job_id): Params<i64>,
    Query(progress): Query<Progress>,
    request: Request,
) -> laravel::Result<StatusCode> {
    let agent = caller(&request)?;
    let content = request.content().or_abort(400)?;
    let ending = progress.done.then_some(Ending {
        exit_code: progress.exit_code.filter(|_| !progress.timed_out),
        timed_out: progress.timed_out,
    });

    // A command started before an update still speaks for the former version.
    let known = Greeting {
        version: agent.version.as_deref(),
        takes_updates: agent.takes_updates,
    };
    contact(&agent, known).await?;

    if jobs::report(&agent, job_id, progress.position, content, ending).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Ok(StatusCode::GONE)
    }
}

async fn is_entitled(agent: &ServerAgent) -> laravel::Result<bool> {
    let holds_the_key = ServerAgent::query()
        .filter(ServerAgent::id.eq(agent.id))
        .filter(ServerAgent::key_hash.eq(agent.key_hash.clone()))
        .exists()
        .await?;

    Ok(holds_the_key
        && Server::query()
            .filter(Server::id.eq(agent.server_id))
            .filter(Server::connection.eq(Connection::Agent))
            .exists()
            .await?)
}
