use laravel::prelude::*;

use super::{List, reached};
use crate::models::Server;
use crate::services::server_inventory::{self, Service};

pub async fn index(server: Server) -> laravel::Result<Json<List<Service>>> {
    Ok(List::json(reached(server_inventory::services(&server).await?)?))
}
