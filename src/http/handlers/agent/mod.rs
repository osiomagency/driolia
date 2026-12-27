//! What the agents call from their servers, see `services/agent/agent.sh`. The answers are in plain text, easy to read
//! for a shell script.
//!
//! The modules are prefixed: `route("…")` must keep a single meaning in the views.

use laravel::prelude::*;

use crate::models::ServerAgent;

pub mod agent_installs;
pub mod agent_jobs;
pub mod agent_reports;
pub mod agent_sessions;

/// The agent that calls, let in by `identify_agent`.
fn caller(request: &Request) -> laravel::Result<ServerAgent> {
    request.extension::<ServerAgent>().cloned().or_abort(401)
}

fn plain_text(text: String) -> Response {
    text.with_header("content-type", "text/plain; charset=UTF-8")
}
