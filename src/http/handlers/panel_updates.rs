//! Whether the panel looks for its own new versions, and the agents install theirs.

use laravel::model::update;
use laravel::prelude::*;

use crate::http::handlers::mail_settings;
use crate::models::PanelUpdates;

#[laravel::input]
#[validate(authenticated)]
pub struct UpdateCheck {
    #[serde(default)]
    is_enabled: bool,
    #[serde(default)]
    updates_agents: bool,
}

pub async fn update(Valid(form): Valid<UpdateCheck>) -> laravel::Result<Redirect> {
    let mut updates = PanelUpdates::current_or_new().await?;

    update!(updates {
        is_enabled: form.is_enabled,
        updates_agents: form.updates_agents,
    })
    .await?;

    Ok(redirect!(mail_settings::edit).with("status", "Réglages des mises à jour enregistrés."))
}
