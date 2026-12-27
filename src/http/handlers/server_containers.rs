use laravel::prelude::*;
use laravel::view::View;

use crate::models::{Server, User};
use crate::services::server_inventory::{self, ContainerName, PowerAction};

#[laravel::input]
#[validate(authenticated)]
pub struct ControlContainer {
    #[validate(bail, required, ContainerName)]
    container: String,
    #[validate(required)]
    action: PowerAction,
}

#[laravel::query]
pub struct ShowLogs {
    #[validate(bail, required, ContainerName)]
    container: String,
}

pub async fn index(server: Server) -> laravel::Result<View> {
    listing(&server, None, None).await
}

/// Start, stop or restart a container, then list the containers again.
pub async fn store(
    server: Server,
    Authenticated(user): Authenticated<User>,
    Valid(form): Valid<ControlContainer>,
) -> laravel::Result<View> {
    match server_inventory::control_container(&server, &user, form.action, &form.container).await? {
        Ok(notice) => listing(&server, Some(notice), None).await,
        Err(failure) => listing(&server, None, Some(failure)).await,
    }
}

/// Show the latest log lines of a container.
pub async fn show(server: Server, Query(query): Query<ShowLogs>) -> laravel::Result<View> {
    let logs = server_inventory::container_logs(&server, &query.container)
        .await?
        .unwrap_or_else(|error| error.to_string());

    Ok(view("servers.partials.logs", data! { title => query.container, logs }))
}

async fn listing(server: &Server, notice: Option<String>, failure: Option<String>) -> laravel::Result<View> {
    let (containers, failure) = match server_inventory::containers(server).await? {
        Ok(containers) => (containers, failure),
        Err(error) => (Vec::new(), failure.or_else(|| Some(error.to_string()))),
    };

    Ok(view(
        "servers.partials.containers",
        data! { server_id => server.id, containers, notice, failure },
    ))
}
