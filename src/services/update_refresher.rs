//! Asks the servers that do not do it on their own to look for new updates, without installing any.

use std::time::Duration;

use laravel::model::update;
use laravel::prelude::*;

use crate::models::{Connection, Server, ServerStatus};
use crate::monitoring::inventory_collector;
use crate::services::server_commander;
use crate::services::ssh::ServerConnector;

const INTERVAL_HOURS: i64 = 24;
const RETRY_HOURS: i64 = 6;
/// A little more than the two tries of the script.
const TIMEOUT: Duration = Duration::from_secs(450);
const MAX_ERROR_LENGTH: usize = 300;

/// Holds no single quote: it is passed to `sh -c` between single quotes.
///
/// Without `Error-Mode`, apt succeeds even when it reached no repository. dnf and yum look on their own
/// each time the inventory asks them for the updates. The second try is for a package manager that was busy.
const REFRESH: &str = r#"
refresh() {
    if command -v apt-get >/dev/null 2>&1; then
        timeout 200 nice -n 19 apt-get -q -o APT::Update::Error-Mode=any update
    elif command -v apk >/dev/null 2>&1; then
        timeout 200 nice -n 19 apk update
    fi
}
refresh >/dev/null 2>&1 || { sleep 20; refresh; }
"#;

/// The servers whose list is too old, among those that the panel was asked to refresh.
pub async fn due() -> laravel::Result<Vec<Server>> {
    let mut servers = Server::query()
        .filter(Server::refreshes_updates.eq(true))
        .filter(Server::status.eq(ServerStatus::Online))
        .filter(Server::connection.ne(Connection::MetricsAgent))
        .order_by(Server::id)
        .get()
        .await?;
    servers.retain(is_due);

    Ok(servers)
}

fn is_due(server: &Server) -> bool {
    let now = laravel::now().timestamp();
    let waited = |hours: i64| {
        server
            .updates_refreshed_at
            .is_none_or(|tried_at| tried_at <= now - hours.hours())
    };

    // apt dates its list from the last try, even a failed one: the age of the list then says nothing.
    if server.updates_refresh_error.is_some() {
        return waited(RETRY_HOURS);
    }

    let list_read_at = server
        .inventory
        .as_ref()
        .and_then(|inventory| inventory.updates_read_at);

    waited(INTERVAL_HOURS) && list_read_at.is_none_or(|read_at| read_at <= now - INTERVAL_HOURS.hours())
}

/// Refresh the list of a server, then read its updates again. Gives the reason when it could not.
pub async fn refresh(server: &mut Server) -> laravel::Result<Option<String>> {
    // Recorded first: a server that never answers is not asked again at each pass.
    update!(server {
        updates_refreshed_at: laravel::now()
    })
    .await?;

    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let command = server_commander::privileged(server, &format!("sh -c '{REFRESH}'"));
    let error = match connector.run(server, &command, None, Some(TIMEOUT)).await {
        Ok(result) if result.timed_out || result.exit_code == Some(124) => {
            Some("Le serveur n'a pas terminé à temps.".to_owned())
        }
        Ok(result) if result.exit_code != Some(0) => Some(reason(&result.output)),
        Ok(_) => None,
        Err(error) => Some(error.to_string()),
    };

    update!(server {
        updates_refresh_error: error.clone()
    })
    .await?;

    if error.is_some() {
        return Ok(error);
    }

    Ok(inventory_collector::collect(server)
        .await?
        .err()
        .map(|error| error.to_string()))
}

/// The line that explains a failure: the first error of apt, or else the last thing that was said.
fn reason(output: &str) -> String {
    let mut lines = output.lines().map(str::trim).filter(|line| !line.is_empty());
    let line = lines
        .clone()
        .find(|line| line.starts_with("E:"))
        .or_else(|| lines.next_back())
        .unwrap_or("Le serveur n'a pas donné d'explication.");

    line.chars().take(MAX_ERROR_LENGTH).collect()
}
