use laravel::model::update;
use laravel::prelude::*;

use crate::models::Server;

/// Forget the SSH identity recorded for the server, so the next connection records the new one.
pub async fn destroy(mut server: Server) -> laravel::Result<Redirect> {
    update!(server {
        host_key: None::<String>
    })
    .await?;

    Ok(Redirect::back().with(
        "status",
        "Empreinte SSH oubliée. La prochaine connexion enregistrera celle que le serveur présente.",
    ))
}
