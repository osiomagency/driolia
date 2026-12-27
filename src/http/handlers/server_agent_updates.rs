//! The signed update of the agent of a server.

use laravel::prelude::*;

use crate::models::{Connection, Server, ServerAgent};
use crate::services::agent::update::{self, UpdateState};

/// What the settings ask again and again while the agent is being updated: the page reloads once it is over.
pub async fn show(server: Server) -> laravel::Result<Response> {
    let agent = ServerAgent::of(server.id).await?;

    if agent.is_some_and(|agent| update::state(&agent) == UpdateState::Running) {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    Ok(StatusCode::NO_CONTENT.with_header("hx-refresh", "true"))
}

pub async fn store(server: Server) -> laravel::Result<Redirect> {
    let agent = ServerAgent::of(server.id)
        .await?
        .filter(|_| server.connection != Connection::Ssh)
        .or_abort(404)?;

    Ok(if update::request(&agent).await? {
        Redirect::back().with("status", "Mise à jour demandée. L'agent la prend dans la minute.")
    } else {
        Redirect::back().with("status", "Cet agent n'a pas de mise à jour à prendre depuis le panel.")
    })
}
