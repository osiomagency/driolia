use laravel::prelude::*;
use serde::Serialize;

use super::reached;
use crate::models::Server;
use crate::services::server_inventory::{self, ServiceName};

#[laravel::query]
pub struct Wanted {
    #[validate(bail, required, ServiceName)]
    unit: String,
}

#[derive(Serialize)]
pub struct Logs {
    unit: String,
    logs: String,
}

/// The latest 200 lines.
pub async fn show(server: Server, Query(wanted): Query<Wanted>) -> laravel::Result<Json<Logs>> {
    let logs = reached(server_inventory::service_logs(&server, &wanted.unit).await?)?;

    Ok(Json(Logs {
        unit: wanted.unit,
        logs,
    }))
}
