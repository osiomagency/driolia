use laravel::axum::extract::WebSocketUpgrade;
use laravel::axum::extract::ws::rejection::WebSocketUpgradeRejection;
use laravel::prelude::*;
use laravel::task;
use tokio::sync::oneshot;
use url::Url;

use crate::models::{Server, User};
use crate::services::ssh::ShellSize;
use crate::services::terminal::{self, Access};
use crate::support::rights::Rights;

/// The size of the terminal in the page, in characters.
#[laravel::query]
pub struct TerminalQuery {
    #[default = 80]
    columns: u16,
    #[default = 24]
    rows: u16,
}

/// A shell on the server, over a WebSocket.
///
/// Without the upgrade it only says why there is none: a page is not told why its WebSocket was refused,
/// so it asks again this way.
pub async fn show(
    server: Server,
    Authenticated(user): Authenticated<User>,
    session: Session,
    rights: Rights,
    Query(size): Query<TerminalQuery>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    request: Request,
) -> laravel::Result<Response> {
    if server.connection.is_agent() || server.is_pending() {
        laravel::abort!(
            409,
            "Ce serveur n'est pas connecté en SSH : il n'a pas de session interactive."
        );
    }

    let Ok(upgrade) = upgrade else {
        laravel::abort!(
            426,
            "La connexion n'est pas arrivée jusqu'au panel en WebSocket. S'il est derrière un proxy, autorise les WebSockets."
        );
    };

    // The cookies come along with the WebSockets that other sites open, and nothing else stops those.
    if !request
        .header("origin")
        .is_some_and(|origin| is_of_panel(origin, &request))
    {
        laravel::abort!(403, "Un terminal ne s'ouvre que depuis les pages du panel.");
    }

    let access = Access::new(&user, &session, &server, &rights);
    let size = ShellSize::new(size.columns, size.rows);
    let (sender, socket) = oneshot::channel();
    let response = upgrade
        .max_message_size(terminal::MAX_MESSAGE_BYTES)
        .max_frame_size(terminal::MAX_MESSAGE_BYTES)
        .on_upgrade(async |socket| {
            let _ = sender.send(socket);
        });

    // In the background of the panel rather than in the task of the upgrade, which knows nothing of it.
    task::background(async move {
        match socket.await {
            Ok(socket) => terminal::serve(socket, server, user, access, size).await,
            Err(_) => Ok(()),
        }
    })?;

    Ok(response.into_response())
}

/// Its address, or the one it was called by: a proxy that is not declared hides the first scheme.
fn is_of_panel(origin: &str, request: &Request) -> bool {
    let configured = Url::parse(&laravel::config().app.url);

    origin.eq_ignore_ascii_case(&request.origin())
        || configured.is_ok_and(|url| origin.eq_ignore_ascii_case(&url.origin().ascii_serialization()))
}
