use laravel::auth::Authenticated;
use laravel::prelude::*;

use crate::http::handlers::{dashboard_panels, dashboards};
use crate::models::{Dashboard, DashboardPanel, User};

/// The same panel once more, to compare two servers for example.
pub async fn store(
    dashboard: Dashboard,
    panel: DashboardPanel,
    Authenticated(user): Authenticated<User>,
) -> laravel::Result<Redirect> {
    dashboard_panels::ensure_belongs(&panel, &dashboard)?;
    dashboards::ensure_changeable(&dashboard, &user)?;
    dashboard_panels::ensure_room(&dashboard).await?;
    let size = (panel.width, panel.height);
    let copy = dashboard_panels::add(&dashboard, panel.kind, panel.title, panel.settings, size).await?;

    dashboard_panels::back_to(&dashboard, &copy)
}
