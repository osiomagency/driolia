use laravel::prelude::*;

use super::{caller, greeting};
use crate::http::middleware::allows;
use crate::models::{Connection, Server};
use crate::monitoring::inventory_collector;
use crate::monitoring::probe_report::ProbeReport;
use crate::services::agent::{contact, update};
use crate::services::server_monitor;

/// An agent sends one of each a minute at most.
const MAX_REPORTS_PER_MINUTE: i64 = 6;

/// Receive what the probe of an agent printed. It can only be about the server of that agent, which learns nothing in
/// return but whether a new version of itself waits for it: 202 instead of 204.
pub async fn store(Params(kind): Params<String>, request: Request) -> laravel::Result<Response> {
    let agent = caller(&request)?;
    let mut server = Server::find(agent.server_id).await?.or_abort(404)?;

    if server.connection != Connection::MetricsAgent {
        laravel::abort!(403, "Ce serveur n'est pas connecté par un agent de métriques.");
    }

    if !allows(&format!("reports:{}", agent.id), MAX_REPORTS_PER_MINUTE).await? {
        return Ok(StatusCode::TOO_MANY_REQUESTS.into_response());
    }

    contact(&agent, greeting(&request)).await?;

    let content = request.content().or_abort(400)?;
    let report = ProbeReport::parse(&String::from_utf8_lossy(content));

    match kind.as_str() {
        "metrics" => {
            if !server_monitor::receive(&mut server, report).await? {
                return Ok(StatusCode::UNPROCESSABLE_ENTITY.into_response());
            }
        }
        "inventory" => inventory_collector::record(&mut server, &report).await?,
        _ => laravel::abort!(404),
    }

    if kind == "metrics" && update::awaits(&agent, greeting(&request)) {
        return Ok(StatusCode::ACCEPTED.into_response());
    }

    Ok(StatusCode::NO_CONTENT.into_response())
}
