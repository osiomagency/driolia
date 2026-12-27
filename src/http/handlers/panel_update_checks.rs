use laravel::prelude::*;

use crate::http::handlers::mail_settings;
use crate::models::PanelUpdates;
use crate::services::panel_updates;

/// Look for a new version right now. The page says what came out of it.
pub async fn store() -> laravel::Result<Redirect> {
    let mut updates = PanelUpdates::current_or_new().await?;

    if updates.is_enabled {
        panel_updates::check(&mut updates).await?;
    }

    Ok(redirect!(mail_settings::edit))
}
