//! The agent of a server, seen from the panel.

use laravel::model::update;
use laravel::prelude::*;
use laravel::validation::invalid;
use laravel::view::View;

use crate::http::pages::server_page;
use crate::models::{Connection, Server};
use crate::services::agent::{self, install};

#[laravel::input]
#[validate(authenticated)]
pub struct InstallAgent {
    #[validate(required.message("Choisis un accès."), invalid = "Choisis un accès.")]
    connection: Connection,
}

/// What the page of a pending server asks again and again: it reloads once the agent has given news.
pub async fn show(server: Server) -> laravel::Result<Response> {
    if !server.is_pending() {
        return Ok(StatusCode::NO_CONTENT.with_header("hx-refresh", "true"));
    }

    let page: View = server_page::agent_progress(&server).await?;

    Ok(page.into_response())
}

/// Create the link that installs the agent, renews its key or changes its access. Nothing changes until it is used.
pub async fn store(mut server: Server, Valid(input): Valid<InstallAgent>) -> laravel::Result<Redirect> {
    if !input.connection.is_agent() {
        invalid!(connection => "Choisis un accès.");
    }

    install::open_link(&server, input.connection).await?;

    // Nothing works yet: the page must already explain the connection that was chosen.
    if server.is_pending() {
        update!(server {
            connection: input.connection,
            connect_token: None::<String>,
            last_error: None::<String>,
        })
        .await?;
    }

    Ok(Redirect::back().with("status", "Commande prête. Lance-la sur le serveur."))
}

/// Revoke the key of the agent.
pub async fn destroy(server: Server) -> laravel::Result<Redirect> {
    agent::revoke(&server).await?;

    Ok(Redirect::back().with("status", "Clé révoquée. L'agent ne peut plus rien envoyer ni recevoir."))
}
