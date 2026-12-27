use laravel::prelude::*;

use super::{List, reached};
use crate::models::Server;
use crate::services::server_inventory::{self, Process};

pub async fn index(server: Server) -> laravel::Result<Json<List<Process>>> {
    Ok(List::json(reached(server_inventory::processes(&server).await?)?))
}
