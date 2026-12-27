use laravel::prelude::*;
use serde::Serialize;

use super::reached;
use crate::models::Server;
use crate::services::server_inventory::{self, ContainerName};

#[laravel::query]
pub struct Wanted {
    #[validate(bail, required, ContainerName)]
    container: String,
}

#[derive(Serialize)]
pub struct Logs {
    container: String,
    logs: String,
}

/// The latest 200 lines.
pub async fn show(server: Server, Query(wanted): Query<Wanted>) -> laravel::Result<Json<Logs>> {
    let logs = reached(server_inventory::container_logs(&server, &wanted.container).await?)?;

    Ok(Json(Logs {
        container: wanted.container,
        logs,
    }))
}
