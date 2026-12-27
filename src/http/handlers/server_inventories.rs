use laravel::view::View;

use crate::http::pages::server_page;
use crate::models::Server;
use crate::monitoring::inventory_collector;

/// Read the inventory of the server again and show it.
pub async fn store(mut server: Server) -> laravel::Result<View> {
    let failure = inventory_collector::collect(&mut server).await?.err();

    Ok(server_page::inventory(&server, failure.map(|error| error.to_string())))
}
