use laravel::auth::Authenticated;
use laravel::model::update;
use laravel::prelude::*;
use laravel::validation::invalid;

use crate::http::handlers::dashboards;
use crate::models::{Dashboard, User};
use crate::support::rights::Rights;
use crate::support::scope::{self, Scope};

#[laravel::input]
#[validate(authenticated)]
pub struct DashboardScope {
    #[validate(required.message("Choisis au moins un serveur."))]
    scope: String,
    /// Whether the page is still being changed.
    edit: Option<String>,
}

/// Keeps the servers that the dashboard shows when it is opened.
pub async fn update(
    mut dashboard: Dashboard,
    Authenticated(user): Authenticated<User>,
    rights: Rights,
    Valid(input): Valid<DashboardScope>,
) -> laravel::Result<Redirect> {
    dashboards::ensure_changeable(&dashboard, &user)?;
    let Some(scope) = Scope::parse(&input.scope) else {
        invalid!(scope => "Choisis au moins un serveur.");
    };

    if !scope::is_offered(&scope, &rights).await? {
        invalid!(scope => scope::gone(&scope));
    }

    update!(dashboard { scope }).await?;
    let page = redirect!(dashboards::show, dashboard.id);

    Ok(if input.edit.is_some() {
        page.with_query([("edit", "1")])
    } else {
        page.with("status", "Ce tableau s'ouvrira sur ces serveurs.")
    })
}
