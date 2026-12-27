use laravel::auth::Authenticated;
use laravel::prelude::*;
use laravel::view::View;

use crate::http::handlers::dashboard_panels::{self, PanelForm};
use crate::http::handlers::dashboards;
use crate::http::pages::custom_dashboard::{DashboardReader, PanelDraft};
use crate::models::{Dashboard, User};
use crate::support::period::Period;
use crate::support::rights::Rights;
use crate::support::scope::Scope;

/// What the panel will show, while its form is being filled. Saves nothing.
pub async fn store(
    dashboard: Dashboard,
    Authenticated(user): Authenticated<User>,
    rights: Rights,
    Valid(input): Valid<PanelForm>,
) -> laravel::Result<View> {
    dashboards::ensure_changeable(&dashboard, &user)?;

    let (kind, title, settings) = match dashboard_panels::draft(&input, &rights).await? {
        Ok(draft) => draft,
        Err(reason) => return Ok(view("dashboards.partials.preview", data! { reason })),
    };
    let draft = PanelDraft {
        kind,
        title: title.as_deref(),
        settings: &settings,
    };
    let period = Period::Last(dashboard.range);
    let reader = DashboardReader::read(&rights, std::slice::from_ref(&draft), Scope::Everything, period).await?;

    Ok(view(
        "dashboards.partials.preview",
        data! { panel => reader.draw(&draft), period => reader.labels(), range => dashboard.range },
    ))
}
