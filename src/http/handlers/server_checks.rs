use laravel::prelude::*;
use laravel::validation::InvalidInput;

use crate::http::handlers::servers;
use crate::http::pages::{dashboard, server_page};
use crate::models::Server;
use crate::services::server_monitor;
use crate::support::rights::Rights;

/// What htmx puts the answer in: the overview of the server page, or a row of the dashboard.
#[laravel::input]
#[derive(Default)]
pub struct Refresh {
    view: Option<String>,
}

/// Connect to the server and refresh its status and metrics.
pub async fn store(mut server: Server, rights: Rights, request: Request) -> laravel::Result<Response> {
    let answered = server_monitor::check(&mut server).await?;

    if request.header("hx-request").is_some() {
        let refresh: Refresh = request.parse().unwrap_or_default();
        let view = match refresh.view.as_deref() {
            Some("overview") => server_page::overview(&server, &rights).await?,
            _ => dashboard::refreshed_row(&server, &rights).await?,
        };

        return Ok(view.into_response());
    }

    let page = redirect!(servers::show, &server);

    if answered {
        return Ok(page
            .with("status", format!("{} répond correctement.", server.name))
            .into_response());
    }

    let reason = server.last_error.unwrap_or_default();

    Ok(page
        .with_errors(InvalidInput::new().with("connection", reason))
        .into_response())
}
