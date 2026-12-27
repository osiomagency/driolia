use laravel::prelude::*;
use laravel::task;

use super::{caller, plain_text};
use crate::models::{Connection, Server};
use crate::services::agent::contact;
use crate::services::server_monitor;

/// Whether the panel sees the server, for the person who has just installed the agent.
pub async fn show(request: Request) -> laravel::Result<Response> {
    let agent = caller(&request)?;
    let server = Server::find(agent.server_id).await?.or_abort(404)?;

    if !server.is_online() || agent.contacted_at.is_none() {
        return Ok(StatusCode::ACCEPTED.into_response());
    }

    Ok(plain_text(format!(
        "Serveur connecté à Driolia : {} est maintenant visible dans le panel.\n",
        server.name
    )))
}

/// The agent of a server starts: check the server without waiting for the next minute.
pub async fn store(request: Request) -> laravel::Result<StatusCode> {
    let agent = caller(&request)?;
    let mut server = Server::find(agent.server_id).await?.or_abort(404)?;

    if server.connection != Connection::Agent {
        laravel::abort!(403, "Ce serveur n'est pas connecté par un agent à accès complet.");
    }

    contact(&agent, request.header("x-agent-version")).await?;
    task::background(async move { server_monitor::check(&mut server).await.map(drop) })?;

    Ok(StatusCode::NO_CONTENT)
}
