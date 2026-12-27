use std::collections::HashMap;

use laravel::db;
use laravel::pagination::Paginator;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;

use super::{check_parameters, per_page};
use crate::models::{
    Connection, Filesystem, Inventory, Readings, Server, ServerAgent, ServerGroup, ServerInfo, ServerStatus,
};
use crate::support::rights::Rights;

#[laravel::query]
#[derive(Serialize)]
pub struct Filters {
    status: Option<ServerStatus>,
    group: Option<i64>,
    per_page: Option<u64>,
}

#[derive(Serialize)]
pub struct ServerItem {
    id: i64,
    name: String,
    status: ServerStatus,
    group: Option<Group>,
    host: Option<String>,
    port: i64,
    username: String,
    /// `ssh` or `agent`.
    connection: &'static str,
    /// None for a server reached over SSH.
    agent: Option<Agent>,
    info: Option<ServerInfo>,
    /// The latest value of each metric.
    metrics: db::Json<Readings>,
    last_error: Option<String>,
    last_seen_at: Option<Timestamp>,
    last_checked_at: Option<Timestamp>,
    maintenance_until: Option<Timestamp>,
    created_at: Timestamp,
}

#[derive(Serialize)]
struct Group {
    id: i64,
    name: String,
}

#[derive(Serialize)]
struct Agent {
    /// `full` or `metrics`.
    mode: &'static str,
    version: Option<String>,
    last_seen_at: Option<Timestamp>,
}

#[derive(Serialize)]
pub struct ServerDetails {
    #[serde(flatten)]
    server: ServerItem,
    filesystems: Vec<Filesystem>,
    inventory: Option<Inventory>,
    inventoried_at: Option<Timestamp>,
}

impl ServerItem {
    fn new(server: Server, group: Option<ServerGroup>, agent: Option<&ServerAgent>) -> Self {
        let mode = match server.connection {
            Connection::Ssh => None,
            Connection::Agent => Some("full"),
            Connection::MetricsAgent => Some("metrics"),
        };

        Self {
            connection: if mode.is_some() { "agent" } else { "ssh" },
            agent: mode.map(|mode| Agent {
                mode,
                version: agent.and_then(|agent| agent.version.clone()),
                last_seen_at: agent.and_then(|agent| agent.contacted_at),
            }),
            maintenance_until: server.maintenance_until.filter(|_| server.is_in_maintenance()),
            id: server.id,
            name: server.name,
            status: server.status,
            group: group.map(|group| Group {
                id: group.id,
                name: group.name,
            }),
            host: server.host,
            port: server.port,
            username: server.username,
            info: server.info,
            metrics: server.metrics,
            last_error: server.last_error,
            last_seen_at: server.last_seen_at,
            last_checked_at: server.last_checked_at,
            created_at: server.created_at,
        }
    }
}

pub async fn index(
    rights: Rights,
    Query(filters): Query<Filters>,
    request: Request,
) -> laravel::Result<Json<Paginator<ServerItem>>> {
    check_parameters(&request, &filters)?;

    let servers = Server::query()
        .with(Server::server_group)
        .filter(rights.servers())
        .filter(Server::status.eq_if_some(filters.status))
        .filter(Server::server_group_id.eq_if_some(filters.group))
        .order_by(Server::name)
        .order_by(Server::id)
        .paginate(per_page(filters.per_page))
        .await?
        .with_query_string();
    let agents: HashMap<_, _> = ServerAgent::query()
        .filter(ServerAgent::server_id.is_in(servers.items().iter().map(|server| server.id)))
        .get()
        .await?
        .into_iter()
        .map(|agent| (agent.server_id, agent))
        .collect();
    let servers = servers.map(|server| {
        let group = server.server_group.as_ref().cloned();
        let agent = agents.get(&server.id);

        ServerItem::new(server, group, agent)
    });

    Ok(Json(servers))
}

pub async fn show(mut server: Server) -> laravel::Result<Json<ServerDetails>> {
    let group = match server.server_group_id {
        Some(id) => ServerGroup::find(id).await?,
        None => None,
    };
    let agent = ServerAgent::of(server.id).await?;

    Ok(Json(ServerDetails {
        filesystems: server.filesystems(),
        inventory: server.inventory.take().map(|inventory| Inventory {
            updates_stamp: None,
            ..inventory
        }),
        inventoried_at: server.inventoried_at,
        server: ServerItem::new(server, group, agent.as_ref()),
    }))
}
