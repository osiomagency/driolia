use laravel::model::update;
use laravel::prelude::*;

use crate::models::{Connection, Server};
use crate::services::agent;

#[laravel::input(fills = Server)]
#[validate(authenticated)]
pub struct ConnectOverSsh {
    #[validate(
        required.message("Indique l'adresse du serveur."),
        max_length(253).message("L'adresse est trop longue."),
        regex(r"\A[A-Za-z0-9.:\-]+\z")
            .message("L'adresse doit être une IP ou un nom de domaine, sans http:// ni espace."),
    )]
    host: String,
    #[validate(
        required.message("Indique le port SSH (22 par défaut)."),
        between(1, 65535).message("Le port SSH doit être compris entre 1 et 65535."),
        invalid = "Le port SSH doit être un nombre.",
    )]
    port: i64,
    #[validate(
        required.message("Indique l'utilisateur SSH (root par défaut)."),
        max_length(32).message("L'utilisateur SSH est trop long."),
        regex(r"\A[a-z_][a-z0-9_-]*\z")
            .message("L'utilisateur SSH doit être un nom d'utilisateur Linux valide, par exemple root ou deploy."),
    )]
    username: String,
}

/// Reach over SSH a server that was connected by an agent. Its history stays.
pub async fn update(mut server: Server, Valid(input): Valid<ConnectOverSsh>) -> laravel::Result<Redirect> {
    let is_same_machine = server.host.as_deref() == Some(input.host.as_str()) && server.port == input.port;
    let host_key = server.host_key.clone().filter(|_| is_same_machine);
    let connect_token = server.is_pending().then(|| laravel::str::random(48));

    agent::revoke(&server).await?;
    update!(server {
        connection: Connection::Ssh,
        host_key,
        connect_token,
        last_error: None::<String>,
        ..input
    })
    .await?;

    Ok(Redirect::back().with(
        "status",
        "Connexion en SSH enregistrée. Autorise la clé du panel sur le serveur, puis teste la connexion.",
    ))
}
