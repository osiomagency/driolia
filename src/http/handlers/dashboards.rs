//! The dashboards that each account makes for itself, and those it shares.

use laravel::auth::Authenticated;
use laravel::db;
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::view::View;
use serde::Serialize;

use crate::http::pages::custom_dashboard::{DashboardReader, PanelDraft, PanelView};
use crate::models::{Dashboard, DashboardPanel, Server, User};
use crate::services::dashboard_templates::Template;
use crate::support::grid::Cell;
use crate::support::period::Period;
use crate::support::rights::Rights;
use crate::support::scope::{self, Scope, ScopeNames};
use crate::support::time_range::TimeRange;

#[laravel::input]
#[validate(authenticated)]
pub struct NewDashboard {
    #[validate(
        required.message("Donne un nom à ce tableau."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    name: String,
    #[validate(required.message("Choisis un point de départ."), invalid = "Choisis un point de départ.")]
    template: Template,
    #[serde(default)]
    is_shared: bool,
}

#[laravel::input]
#[validate(authenticated)]
pub struct DashboardForm {
    #[validate(
        required.message("Donne un nom à ce tableau."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    name: String,
    #[validate(required.message("Choisis une période."), invalid = "Choisis une période.")]
    range: TimeRange,
    #[serde(default)]
    is_shared: bool,
}

#[laravel::query]
pub struct Shown {
    range: Option<TimeRange>,
    /// Unix times, for the part of a chart that was picked with the pointer.
    from: Option<i64>,
    to: Option<i64>,
    /// `Scope::value()`: the servers of the panels that follow the choice at the top of the page.
    scope: Option<String>,
    edit: Option<String>,
}

#[derive(Serialize)]
struct Card {
    id: i64,
    name: String,
    is_shared: bool,
    author: Option<String>,
    /// The icons of its panels where they are, to recognize it at a glance.
    panels: Vec<(Cell, &'static str)>,
    rows: i64,
}

#[derive(Serialize)]
struct PlacedPanel {
    cell: Cell,
    /// The servers it keeps to itself, None when it follows the choice at the top of the page.
    own_servers: Option<String>,
    shows_servers: bool,
    #[serde(flatten)]
    view: PanelView,
}

pub async fn index(Authenticated(user): Authenticated<User>) -> laravel::Result<View> {
    let dashboards = Dashboard::query()
        .with((Dashboard::user, Dashboard::panels))
        .filter(Dashboard::is_visible_to(&user))
        .order_by(Dashboard::name)
        .order_by(Dashboard::id)
        .get()
        .await?;
    let (own, shared): (Vec<_>, Vec<_>) = dashboards
        .into_iter()
        .partition(|dashboard| dashboard.user_id == Some(user.id));
    let cards = |dashboards: Vec<Dashboard>| dashboards.iter().map(Card::of).collect::<Vec<_>>();

    Ok(view(
        "dashboards.index",
        data! { own => cards(own), shared => cards(shared) },
    ))
}

pub async fn create() -> laravel::Result<View> {
    let templates = Template::ALL.map(|template| (template, template.label(), template.description()));

    Ok(view("dashboards.create", data! { templates }))
}

pub async fn store(
    Authenticated(user): Authenticated<User>,
    Valid(input): Valid<NewDashboard>,
) -> laravel::Result<Redirect> {
    let dashboard = db::transaction(async |_| {
        let dashboard = create!(Dashboard {
            user_id: user.id,
            name: input.name,
            is_shared: input.is_shared,
        })
        .await?;
        input.template.fill(&dashboard).await?;

        Ok(dashboard)
    })
    .await?;

    Ok(redirect!(show, dashboard.id)
        .with_query([("edit", "1")])
        .with("status", format!("Tableau « {} » créé.", dashboard.name)))
}

pub async fn show(
    dashboard: Dashboard,
    Authenticated(user): Authenticated<User>,
    rights: Rights,
    Query(shown): Query<Shown>,
) -> laravel::Result<View> {
    ensure_visible(&dashboard, &user)?;

    let may_change = dashboard.may_be_changed_by(&user);
    let is_editing = may_change && shown.edit.is_some();
    let range = shown.range.unwrap_or(dashboard.range);
    let period = Period::new(range, shown.from, shown.to);
    // While it is being changed, what is on screen is what is saved.
    let scope = shown
        .scope
        .as_deref()
        .filter(|_| !is_editing)
        .and_then(Scope::parse)
        .unwrap_or_else(|| dashboard.scope.clone());

    // From top to bottom: the order they are read in, and the one of the phones.
    let panels = panels_of(&dashboard).await?;
    let drafts: Vec<_> = panels.iter().map(PanelDraft::from).collect();
    let reader = DashboardReader::read(&rights, &drafts, scope.clone(), period).await?;
    let is_filterable = panels
        .iter()
        .any(|panel| panel.settings.scope.is_none() && panel.shows_servers());
    let names = ScopeNames::load_for(&rights).await?;
    let has_servers = Server::query().filter(rights.servers()).exists().await?;
    let placed: Vec<_> = panels
        .iter()
        .zip(&drafts)
        .map(|(panel, draft)| PlacedPanel {
            cell: panel.cell(),
            own_servers: panel
                .settings
                .scope
                .as_deref()
                .and_then(Scope::parse)
                .map(|scope| names.describe(&scope)),
            shows_servers: panel.shows_servers(),
            view: reader.draw(draft),
        })
        .collect();

    Ok(view(
        "dashboards.show",
        data! {
            panels => placed,
            range,
            // The switch then shows that none of the usual periods is on screen.
            current_range => period.is_live().then_some(range),
            period => reader.labels(),
            is_live => period.is_live(),
            scope => scope.value(),
            // Another choice than the one it opens on.
            is_other_scope => scope != dashboard.scope,
            scopes => scope::choices(&rights).await?,
            is_filterable => is_filterable && has_servers,
            changeable => has_servers && panels.iter().any(DashboardPanel::shows_servers),
            own_count => panels
                .iter()
                .filter(|panel| panel.shows_servers() && panel.settings.scope.is_some())
                .count(),
            is_editing,
            may_change,
            is_own => dashboard.user_id == Some(user.id),
            is_full => panels.len() >= DashboardPanel::MAX_PER_DASHBOARD,
            dashboard,
        },
    ))
}

pub async fn edit(dashboard: Dashboard, Authenticated(user): Authenticated<User>) -> laravel::Result<View> {
    ensure_changeable(&dashboard, &user)?;
    let ranges = TimeRange::ALL.map(|range| (range, range.label()));

    Ok(view("dashboards.edit", data! { dashboard, ranges }))
}

pub async fn update(
    mut dashboard: Dashboard,
    Authenticated(user): Authenticated<User>,
    Valid(input): Valid<DashboardForm>,
) -> laravel::Result<Redirect> {
    ensure_changeable(&dashboard, &user)?;

    // Nobody would see it any more, not even who makes it private.
    if dashboard.user_id != Some(user.id) && !input.is_shared {
        laravel::abort!(
            403,
            "Seule la personne qui a créé ce tableau peut arrêter de le partager."
        );
    }

    update!(dashboard {
        name: input.name,
        range: input.range,
        is_shared: input.is_shared,
    })
    .await?;

    Ok(redirect!(show, dashboard.id).with("status", format!("Tableau « {} » enregistré.", dashboard.name)))
}

pub async fn destroy(dashboard: Dashboard, Authenticated(user): Authenticated<User>) -> laravel::Result<Redirect> {
    ensure_changeable(&dashboard, &user)?;
    let status = format!("Tableau « {} » supprimé.", dashboard.name);
    dashboard.delete().await?;

    Ok(redirect!(index).with("status", status))
}

/// In reading order.
pub(super) async fn panels_of(dashboard: &Dashboard) -> laravel::Result<Vec<DashboardPanel>> {
    DashboardPanel::query()
        .filter(DashboardPanel::dashboard_id.eq(dashboard.id))
        .order_by(DashboardPanel::y)
        .order_by(DashboardPanel::x)
        .order_by(DashboardPanel::id)
        .get()
        .await
}

/// It does not say that somebody else has a dashboard with this id.
pub(super) fn ensure_visible(dashboard: &Dashboard, user: &User) -> laravel::Result<()> {
    if !dashboard.may_be_seen_by(user) {
        laravel::abort!(404);
    }

    Ok(())
}

pub(super) fn ensure_changeable(dashboard: &Dashboard, user: &User) -> laravel::Result<()> {
    ensure_visible(dashboard, user)?;

    if !dashboard.may_be_changed_by(user) {
        laravel::abort!(
            403,
            "Ce tableau est à quelqu'un d'autre. Duplique-le pour en faire le tien."
        );
    }

    Ok(())
}

impl Card {
    /// The `user` and `panels` relationships must be loaded.
    fn of(dashboard: &Dashboard) -> Self {
        let panels: Vec<_> = dashboard
            .panels
            .iter()
            .map(|panel| (panel.cell(), panel.kind.icon()))
            .collect();

        Self {
            id: dashboard.id,
            name: dashboard.name.clone(),
            is_shared: dashboard.is_shared,
            author: dashboard.user.as_ref().map(|user| user.name.clone()),
            rows: panels.iter().map(|(cell, _)| cell.y + cell.height).max().unwrap_or(0),
            panels,
        }
    }
}
