//! Called once from a server, with the one-time token of its install link.

use laravel::prelude::*;

use super::plain_text;
use crate::models::{Connection, ServerAgent};
use crate::services::agent::{install, installer};

/// Serve the script that installs the agent. It holds no key.
pub async fn show(agent: ServerAgent) -> laravel::Result<Response> {
    let token = agent.open_install_token().or_abort(404)?;
    let panel_url = laravel::url::to("/");

    if !install::is_acceptable(&panel_url) {
        laravel::abort!(403, "Le panel doit être en HTTPS pour installer un agent.");
    }

    Ok(plain_text(installer(
        panel_url.trim_end_matches('/'),
        &route!(store, token)?,
        agent.install_connection.unwrap_or(Connection::Agent),
    )))
}

/// Exchange the token for the key of the agent. This is the only time the key is shown.
pub async fn store(agent: ServerAgent) -> laravel::Result<Response> {
    let key = install::exchange(&agent).await?.or_abort(404)?;

    Ok(plain_text(key).with_header("cache-control", "no-store"))
}
