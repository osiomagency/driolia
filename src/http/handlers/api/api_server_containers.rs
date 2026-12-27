use laravel::prelude::*;

use super::{List, reached};
use crate::models::Server;
use crate::services::server_inventory::{self, Container};

pub async fn index(server: Server) -> laravel::Result<Json<List<Container>>> {
    Ok(List::json(reached(server_inventory::containers(&server).await?)?))
}
