use laravel::prelude::*;
use laravel::view::View;

use crate::models::{Server, User};
use crate::services::server_inventory::{self, PowerAction, ServiceName};

#[laravel::input]
#[validate(authenticated)]
pub struct ControlService {
    #[validate(bail, required, ServiceName)]
    unit: String,
    #[validate(required)]
    action: PowerAction,
}

#[laravel::query]
pub struct ShowLogs {
    #[validate(bail, required, ServiceName)]
    unit: String,
}

pub async fn index(server: Server) -> laravel::Result<View> {
    listing(&server, None, None).await
}

/// Start, stop or restart a service, then list the services again.
pub async fn store(
    server: Server,
    Authenticated(user): Authenticated<User>,
    Valid(form): Valid<ControlService>,
) -> laravel::Result<View> {
    match server_inventory::control_service(&server, &user, form.action, &form.unit).await? {
        Ok(notice) => listing(&server, Some(notice), None).await,
        Err(failure) => listing(&server, None, Some(failure)).await,
    }
}

/// Show the latest journal lines of a service.
pub async fn show(server: Server, Query(query): Query<ShowLogs>) -> laravel::Result<View> {
    let logs = server_inventory::service_logs(&server, &query.unit)
        .await?
        .unwrap_or_else(|error| error.to_string());

    Ok(view("servers.partials.logs", data! { title => query.unit, logs }))
}

async fn listing(server: &Server, notice: Option<String>, failure: Option<String>) -> laravel::Result<View> {
    let (services, failure) = match server_inventory::services(server).await? {
        Ok(services) => (services, failure),
        Err(error) => (Vec::new(), failure.or_else(|| Some(error.to_string()))),
    };

    Ok(view(
        "servers.partials.services",
        data! { server_id => server.id, services, notice, failure },
    ))
}
