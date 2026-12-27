use laravel::model::update;
use laravel::prelude::*;
use laravel::time::Timestamp;

use crate::http::handlers::server_maintenances::StartMaintenance;
use crate::models::{Server, ServerGroup};

/// Silence the alerts of every server of a group for a while.
pub async fn store(group: ServerGroup, Valid(form): Valid<StartMaintenance>) -> laravel::Result<Redirect> {
    let duration = form.duration()?;

    update!(Server::query().filter(Server::server_group_id.eq(group.id)) {
        maintenance_until: form.end(),
    })
    .await?;

    Ok(Redirect::back().with(
        "status",
        format!("Alertes du groupe « {} » suspendues pendant {duration}.", group.name),
    ))
}

pub async fn destroy(group: ServerGroup) -> laravel::Result<Redirect> {
    update!(Server::query().filter(Server::server_group_id.eq(group.id)) {
        maintenance_until: None::<Timestamp>,
    })
    .await?;

    Ok(Redirect::back().with(
        "status",
        format!("Les alertes du groupe « {} » sont de nouveau envoyées.", group.name),
    ))
}
