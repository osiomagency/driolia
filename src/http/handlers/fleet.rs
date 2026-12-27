use laravel::prelude::*;
use laravel::view::View;
use serde::Serialize;

use crate::models::{Connection, Server};
use crate::support::rights::Rights;

#[derive(Serialize)]
struct Target {
    id: i64,
    name: String,
    is_online: bool,
    server_group_id: Option<i64>,
}

/// Show the page that runs one command on several servers at once.
pub async fn show(rights: Rights) -> laravel::Result<View> {
    let servers: Vec<Target> = Server::query()
        .filter(!Server::last_seen_at.is_null())
        .filter(rights.servers())
        .filter(Server::connection.ne(Connection::MetricsAgent))
        .order_by(Server::name)
        .order_by(Server::id)
        .get()
        .await?
        .into_iter()
        .map(|server| Target {
            id: server.id,
            is_online: server.is_online(),
            server_group_id: server.server_group_id,
            name: server.name,
        })
        .collect();

    let has_metrics_agents = Server::query()
        .filter(Server::connection.eq(Connection::MetricsAgent))
        .exists()
        .await?;

    Ok(view("fleet.show", data! { servers, has_metrics_agents }))
}
