use laravel::auth::Authenticated;
use laravel::db;
use laravel::model::update;
use laravel::prelude::*;
use laravel::validation::invalid;

use crate::http::handlers::dashboard_panels::{self, FOLLOWS};
use crate::http::handlers::dashboards;
use crate::models::{Dashboard, User};
use crate::support::rights::Rights;

#[laravel::input]
#[validate(authenticated)]
pub struct PanelScopes {
    #[validate(required.message("Choisis au moins un serveur."))]
    panel_scope: String,
    #[serde(default)]
    panels: Vec<i64>,
}

/// Gives the same servers to several panels at once.
pub async fn update(
    dashboard: Dashboard,
    Authenticated(user): Authenticated<User>,
    rights: Rights,
    Valid(input): Valid<PanelScopes>,
) -> laravel::Result<Redirect> {
    dashboards::ensure_changeable(&dashboard, &user)?;
    let scope = match dashboard_panels::scope_of(&input.panel_scope, &rights).await? {
        Ok(scope) => scope,
        Err((_, message)) => invalid!(panel_scope => message),
    };
    let mut panels = dashboards::panels_of(&dashboard).await?;
    panels.retain(|panel| input.panels.contains(&panel.id) && panel.shows_servers());

    if panels.is_empty() {
        invalid!(panels => "Coche au moins un panneau.");
    }

    let count = panels.len();

    db::transaction(async |_| {
        for mut panel in panels {
            let mut settings = panel.settings.clone();
            settings.scope = scope.clone();
            update!(panel { settings }).await?;
        }

        Ok(())
    })
    .await?;

    let changed = if count > 1 {
        format!("{count} panneaux changés")
    } else {
        "1 panneau changé".to_owned()
    };
    let status = if input.panel_scope == FOLLOWS {
        format!("{changed} : le choix en haut du tableau s'y applique.")
    } else {
        format!("{changed}.")
    };

    Ok(redirect!(dashboards::show, dashboard.id)
        .with_query([("edit", "1")])
        .with("status", status))
}
