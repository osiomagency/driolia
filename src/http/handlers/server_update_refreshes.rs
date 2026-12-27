use laravel::model::update;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::view::View;

use crate::http::pages::server_page;
use crate::models::Server;

#[laravel::input]
#[validate(authenticated)]
pub struct UpdateRefresh {
    #[serde(default)]
    is_enabled: bool,
}

/// Choose whether the panel asks this server to look for new updates every day.
pub async fn update(mut server: Server, Valid(form): Valid<UpdateRefresh>) -> laravel::Result<View> {
    // What happened before the choice must not delay the first pass.
    update!(server {
        refreshes_updates: form.is_enabled,
        updates_refreshed_at: None::<Timestamp>,
        updates_refresh_error: None::<String>,
    })
    .await?;

    Ok(server_page::inventory(&server, None))
}
