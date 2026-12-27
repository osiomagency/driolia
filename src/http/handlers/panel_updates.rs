//! Whether the panel looks for its own new versions.

use laravel::model::update;
use laravel::prelude::*;

use crate::http::handlers::mail_settings;
use crate::models::PanelUpdates;

#[laravel::input]
#[validate(authenticated)]
pub struct UpdateCheck {
    #[serde(default)]
    is_enabled: bool,
}

pub async fn update(Valid(form): Valid<UpdateCheck>) -> laravel::Result<Redirect> {
    let mut updates = PanelUpdates::current_or_new().await?;

    update!(updates {
        is_enabled: form.is_enabled
    })
    .await?;

    Ok(redirect!(mail_settings::edit).with(
        "status",
        if form.is_enabled {
            "Le panel cherchera ses nouvelles versions chaque jour."
        } else {
            "Le panel ne cherchera plus ses nouvelles versions."
        },
    ))
}
