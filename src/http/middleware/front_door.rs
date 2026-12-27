use laravel::http::{Next, StatusCode, middleware};
use laravel::prelude::*;

use crate::http::middleware::agent::allows;
use crate::models::AccessRules;
use crate::services::panel_access;
use crate::support::networks;

/// Refuses the requests made to another name than that of the panel, then those that come from outside of the
/// allowed addresses. Runs before everything else, files and unknown pages included.
///
/// The servers call from anywhere, with secrets of their own, and `/up` only says that the panel runs: the list of
/// addresses does not apply to them.
#[middleware]
pub async fn guard_front_door(request: Request, next: Next) -> laravel::Result<Response> {
    if is_called_by_machines(request.path()) {
        return Ok(next.run(request).await);
    }

    if !serves(&request) {
        // Helps whoever sets the panel up, without letting a stranger fill the log.
        if allows("unknown-host", 1).await? {
            tracing::warn!(
                app_url = laravel::config().app.url,
                "a request for another host was refused: if it is yours, put it in APP_URL"
            );
        }

        return Ok((StatusCode::BAD_REQUEST, "Requête refusée.\n").into_response());
    }

    let allowed = AccessRules::networks().await?;

    if !allowed.is_empty() && !networks::contain(&allowed, request.ip()) {
        return Ok((StatusCode::FORBIDDEN, "Accès refusé.\n").into_response());
    }

    Ok(next.run(request).await)
}

fn is_called_by_machines(path: &str) -> bool {
    path == "/up" || path.starts_with("/agent/") || path.starts_with("/connect/")
}

/// The links of the panel, those of its e-mails included, are built from the host of the request: a forged one would
/// send whoever clicks somewhere else. On a panel that only this machine reaches, it also stops the sites that give
/// their name the address 127.0.0.1.
fn serves(request: &Request) -> bool {
    let host = request.host().to_ascii_lowercase();
    let own = panel_access::own_host();

    if networks::is_local_name(&host) {
        return networks::is_local_name(&own) || request.ip().to_canonical().is_loopback();
    }

    !own.is_empty() && (host == own || host.strip_suffix(&own).is_some_and(|rest| rest.ends_with('.')))
}
