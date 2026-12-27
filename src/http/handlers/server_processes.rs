use laravel::prelude::*;
use laravel::view::View;

use crate::models::Server;
use crate::services::server_inventory;

pub async fn index(server: Server) -> laravel::Result<View> {
    let (processes, failure) = match server_inventory::processes(&server).await? {
        Ok(processes) => (processes, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };

    Ok(view("servers.partials.processes", data! { processes, failure }))
}
