//! What the agents call from their servers, see `services/agent/agent.sh`. The answers are in plain text, easy to read
//! for a shell script.
//!
//! The modules are prefixed: `route("…")` must keep a single meaning in the views.

use laravel::prelude::*;

use crate::models::ServerAgent;
use crate::services::agent::Greeting;

pub mod agent_installs;
pub mod agent_jobs;
pub mod agent_releases;
pub mod agent_reports;
pub mod agent_sessions;

/// The agent that calls, let in by `identify_agent`.
fn caller(request: &Request) -> laravel::Result<ServerAgent> {
    request.extension::<ServerAgent>().cloned().or_abort(401)
}

fn greeting(request: &Request) -> Greeting<'_> {
    Greeting {
        version: request.header("x-agent-version"),
        takes_updates: request.header("x-agent-updates") == Some("yes"),
    }
}

fn plain_text(text: String) -> Response {
    text.with_header("content-type", "text/plain; charset=UTF-8")
}
