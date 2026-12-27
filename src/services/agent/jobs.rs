//! The commands waiting for an agent, those it runs and what they print.
//!
//! The web server talks to the agents while the scheduler, another process, also has commands for
//! them. Everything goes through the database.

use laravel::db;
use laravel::model::{create, update};
use laravel::prelude::*;

use crate::models::{AgentJob, AgentJobOutput, AgentJobState, ServerAgent};

/// How many commands of each kind an agent runs at the same time. They are counted apart: long
/// commands must not hold back the metrics.
const MAX_RUNNING: u64 = 6;

/// An agent says at least every 15 seconds that a command goes on.
pub const MAX_SILENCE_SECONDS: i64 = 60;

/// Left to an agent, after the timeout of a command, to stop it and to say so.
const REPORT_SECONDS: i64 = 20;

/// The most output, in bytes, accepted for one command. The agent stops a little before.
const MAX_OUTPUT_BYTES: i64 = 3_000_000;

/// Take the next command of this agent, if there is one. It will never be given again, even when
/// the answer gets lost: running a command twice is worse than not running it.
pub async fn take(agent: &ServerAgent) -> laravel::Result<Option<AgentJob>> {
    let now = laravel::now().timestamp();
    let waiting = AgentJob::query()
        .filter(AgentJob::server_id.eq(agent.server_id))
        .filter(AgentJob::state.eq(AgentJobState::Waiting))
        .filter(AgentJob::expires_at.gt(now))
        .order_by(AgentJob::id)
        .get()
        .await?;

    for job in waiting {
        if count_running(agent.server_id, job.is_long).await? >= MAX_RUNNING {
            continue;
        }

        let taken = update!(
            AgentJob::query()
                .filter(AgentJob::id.eq(job.id))
                .filter(AgentJob::state.eq(AgentJobState::Waiting))
            {
                state: AgentJobState::Running,
                reported_at: now,
                expires_at: now + (job.timeout_seconds + REPORT_SECONDS).seconds(),
            }
        )
        .await?;

        if taken == 1 {
            return Ok(Some(job));
        }
    }

    Ok(None)
}

async fn count_running(server_id: i64, is_long: bool) -> laravel::Result<u64> {
    let now = laravel::now().timestamp();

    AgentJob::query()
        .filter(AgentJob::server_id.eq(server_id))
        .filter(AgentJob::state.eq(AgentJobState::Running))
        .filter(AgentJob::is_long.eq(is_long))
        .filter(AgentJob::expires_at.gt(now))
        .filter(AgentJob::reported_at.gt(now - MAX_SILENCE_SECONDS.seconds()))
        .count()
        .await
}

/// How a command ended.
pub struct Ending {
    pub exit_code: Option<i64>,
    pub timed_out: bool,
}

/// Keep what an agent says about a command: a piece of its output, and how it ended if it did.
/// False when nobody waits for it any more.
pub async fn report(
    agent: &ServerAgent,
    job_id: i64,
    position: i64,
    content: &[u8],
    ending: Option<Ending>,
) -> laravel::Result<bool> {
    let is_acceptable = position >= 0 && position.saturating_add(content.len() as i64) <= MAX_OUTPUT_BYTES;

    if !is_acceptable {
        return Ok(false);
    }

    db::transaction(async |_| {
        // The agent repeats a call whose answer is late: the two must not add the same piece.
        let job = AgentJob::query()
            .filter(AgentJob::id.eq(job_id))
            .lock_for_update()
            .first()
            .await?;
        let mut job = match job {
            Some(job) if job.server_id == agent.server_id && job.state != AgentJobState::Waiting => job,
            _ => return Ok(false),
        };

        // The agent did not get the answer to its last call and repeats it.
        if job.state == AgentJobState::Done {
            return Ok(true);
        }

        let is_known = content.is_empty()
            || AgentJobOutput::query()
                .filter(AgentJobOutput::agent_job_id.eq(job_id))
                .filter(AgentJobOutput::position.eq(position))
                .exists()
                .await?;

        if !is_known {
            create!(AgentJobOutput {
                agent_job_id: job_id,
                position,
                content: content.to_vec(),
            })
            .await?;
        }

        match ending {
            Some(ending) => {
                update!(job {
                    state: AgentJobState::Done,
                    exit_code: ending.exit_code,
                    timed_out: ending.timed_out,
                    reported_at: laravel::now(),
                })
                .await?;
            }
            None => {
                update!(job {
                    reported_at: laravel::now()
                })
                .await?;
            }
        }

        Ok(true)
    })
    .await
}

/// Forget everything meant for a server.
pub async fn forget_all(server_id: i64) -> laravel::Result<()> {
    AgentJob::query()
        .filter(AgentJob::server_id.eq(server_id))
        .delete()
        .await?;

    Ok(())
}

/// Delete what nobody read, for example because the panel was stopped meanwhile.
pub async fn prune() -> laravel::Result<u64> {
    AgentJob::query()
        .filter(AgentJob::expires_at.lt(laravel::now().timestamp() - 5.minutes()))
        .delete()
        .await
}
