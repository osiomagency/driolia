//! Endpoints called from a server, identified by the one-time token of a pending server.

use laravel::model::update;
use laravel::prelude::*;

use crate::models::Server;
use crate::services::{connect_script, server_monitor};

/// Serve the script that authorizes the panel's key on the server.
pub async fn show(server: Server) -> laravel::Result<Response> {
    let callback_url = route!(store, server.connect_token.as_deref())?;

    Ok(plain_text(connect_script::script(&server, &callback_url)))
}

/// Called by the script once the key is installed: connect back and report the outcome in plain text.
pub async fn store(mut server: Server, request: Request) -> laravel::Result<Response> {
    if server.host.as_deref().is_none_or(|host| host.trim().is_empty()) {
        update!(server {
            host: request.ip().to_canonical().to_string()
        })
        .await?;
    }

    let message = if server_monitor::check(&mut server).await? {
        format!(
            "Serveur connecté à Driolia : {} est maintenant visible dans le panel.\n",
            server.name
        )
    } else {
        format!(
            "Clé installée, mais le panel n'a pas pu se connecter à {}:{}.\n{}\n\
             Corrige l'adresse ou le port dans le panel, puis clique sur « Tester la connexion ».\n",
            server.host.as_deref().unwrap_or_default(),
            server.port,
            server.last_error.as_deref().unwrap_or_default()
        )
    };

    Ok(plain_text(message))
}

fn plain_text(text: String) -> Response {
    text.with_header("content-type", "text/plain; charset=UTF-8")
}
