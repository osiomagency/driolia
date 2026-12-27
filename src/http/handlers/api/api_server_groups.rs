use laravel::prelude::*;
use serde::Serialize;

use super::List;
use crate::models::ServerGroup;
use crate::support::rights::Rights;

#[derive(Serialize)]
pub struct Group {
    id: i64,
    name: String,
    server_ids: Vec<i64>,
}

pub async fn index(rights: Rights) -> laravel::Result<Json<List<Group>>> {
    let groups = ServerGroup::query()
        .with(ServerGroup::servers)
        .filter(rights.server_groups())
        .order_by(ServerGroup::name)
        .get()
        .await?;

    Ok(List::json(groups.into_iter().map(|group| Group {
        id: group.id,
        server_ids: group.servers.iter().map(|server| server.id).collect(),
        name: group.name,
    })))
}
