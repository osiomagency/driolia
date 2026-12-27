use laravel::auth::Authenticated;
use laravel::db;
use laravel::model::create;
use laravel::prelude::*;

use crate::http::handlers::dashboards;
use crate::models::{Dashboard, DashboardPanel, User};

/// Makes one's own copy of a dashboard, to change the one of somebody else for example.
pub async fn store(dashboard: Dashboard, Authenticated(user): Authenticated<User>) -> laravel::Result<Redirect> {
    dashboards::ensure_visible(&dashboard, &user)?;
    let panels = dashboards::panels_of(&dashboard).await?;
    let name: String = format!("Copie de {}", dashboard.name).chars().take(80).collect();

    let copy = db::transaction(async |_| {
        let copy = create!(Dashboard {
            user_id: user.id,
            name,
            range: dashboard.range,
            scope: dashboard.scope.clone(),
        })
        .await?;

        for panel in panels {
            create!(DashboardPanel {
                dashboard_id: copy.id,
                kind: panel.kind,
                title: panel.title,
                settings: panel.settings,
                x: panel.x,
                y: panel.y,
                width: panel.width,
                height: panel.height,
            })
            .await?;
        }

        Ok(copy)
    })
    .await?;

    Ok(redirect!(dashboards::show, copy.id)
        .with_query([("edit", "1")])
        .with("status", "Voici ta copie. Toi seul la vois."))
}
