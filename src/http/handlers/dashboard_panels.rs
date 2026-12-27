//! The panels of a dashboard, one form for every kind.

use laravel::auth::Authenticated;
use laravel::db;
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::validation::invalid;
use laravel::view::View;
use serde::Serialize;

use crate::http::handlers::{dashboard_layouts, dashboards};
use crate::models::{
    AlertOperator, Calculation, Combine, Dashboard, DashboardPanel, Monitor, PanelKind, PanelSettings, User,
};
use crate::monitoring::metric_catalog::{self, MetricCatalog};
use crate::support::rights::Rights;
use crate::support::scope::{self, Scope};
use crate::support::{format, grid};

/// What the select of the servers holds for a panel that follows the choice at the top of the page.
pub(super) const FOLLOWS: &str = "dashboard";

/// The fields of the metrics, in order.
const METRIC_FIELDS: [&str; 4] = ["metric", "second_metric", "third_metric", "fourth_metric"];

#[laravel::input]
#[validate(authenticated)]
pub struct PanelForm {
    #[validate(
        required.message("Choisis un type de panneau."),
        invalid = "Choisis un type de panneau.",
    )]
    kind: PanelKind,
    #[validate(max_length(80).message("Le titre ne peut pas dépasser 80 caractères."))]
    title: Option<String>,
    metric: Option<String>,
    second_metric: Option<String>,
    third_metric: Option<String>,
    fourth_metric: Option<String>,
    #[validate(max_length(120).message("Ce nom est trop long."))]
    instance: Option<String>,
    scope: Option<String>,
    #[validate(invalid = "Cette sonde n'existe plus.")]
    monitor_id: Option<i64>,
    #[validate(invalid = "Choisis dans la liste.")]
    combine: Option<Combine>,
    #[validate(invalid = "Choisis dans la liste.")]
    calculation: Option<Calculation>,
    #[validate(invalid = "Choisis « au-dessus de » ou « en dessous de ».")]
    worse: Option<AlertOperator>,
    warn_at: Option<String>,
    bad_at: Option<String>,
    maximum: Option<String>,
    #[serde(default)]
    shows_legend: bool,
    #[validate(max_length(2000).message("Le texte ne peut pas dépasser 2 000 caractères."))]
    text: Option<String>,
}

/// The field at fault, and what to say about it.
pub(super) type Refusal = (&'static str, String);

impl PanelForm {
    fn title(&self) -> Option<String> {
        filled(&self.title)
    }

    /// Only what the kind uses: the rest of the form was hidden.
    async fn settings(&self, rights: &Rights) -> laravel::Result<Result<PanelSettings, Refusal>> {
        if self.kind == PanelKind::Text {
            return Ok(match filled(&self.text) {
                None => Err(("text", "Écris le texte de la note.".to_owned())),
                text => Ok(PanelSettings {
                    text,
                    ..PanelSettings::default()
                }),
            });
        }

        let scope = match scope_of(self.scope.as_deref().unwrap_or(FOLLOWS), rights).await? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };

        if !self.kind.reads_metrics() {
            return Ok(Ok(PanelSettings {
                scope,
                ..PanelSettings::default()
            }));
        }

        let metrics = match self.metrics(&MetricCatalog::of(rights).await?) {
            Ok(metrics) => metrics,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let monitor_id = self.monitor_id.filter(|_| metric_catalog::is_of_monitors(&metrics[0]));

        if let Some(id) = monitor_id
            && !Monitor::query()
                .filter(Monitor::id.eq(id))
                .filter(rights.monitors())
                .exists()
                .await?
        {
            return Ok(Err(("monitor_id", "Cette sonde n'existe plus.".to_owned())));
        }

        Ok(self.scale().map(|(worse, warn_at, bad_at, maximum)| PanelSettings {
            metrics,
            instance: filled(&self.instance),
            scope,
            monitor_id,
            combine: self.combine.unwrap_or_default(),
            calculation: self.calculation.unwrap_or_default(),
            worse,
            warn_at,
            bad_at,
            maximum,
            hides_legend: self.kind == PanelKind::Chart && !self.shows_legend,
            text: None,
        }))
    }

    /// At least one, each of them once, and all of them comparable when they share a scale.
    fn metrics(&self, catalog: &MetricCatalog) -> Result<Vec<String>, Refusal> {
        let fields = [
            &self.metric,
            &self.second_metric,
            &self.third_metric,
            &self.fourth_metric,
        ];
        let mut metrics: Vec<String> = Vec::new();

        for (name, field) in METRIC_FIELDS.into_iter().zip(fields).take(self.kind.max_metrics()) {
            let Some(metric) = filled(field) else { continue };

            if !catalog.is_choice(&metric, true) {
                return Err((name, "Choisis une métrique dans la liste.".to_owned()));
            }

            if let Some(first) = metrics.first() {
                if metric_catalog::is_of_monitors(first) != metric_catalog::is_of_monitors(&metric) {
                    return Err((
                        name,
                        "Les métriques des sondes et celles des serveurs vont dans deux panneaux.".to_owned(),
                    ));
                }

                let (unit, expected) = (catalog.describe(&metric).unit, catalog.describe(first).unit);

                if self.kind == PanelKind::Chart && unit != expected {
                    return Err((
                        name,
                        format!(
                            "Choisis une métrique dans la même unité que la première ({}).",
                            expected.symbol()
                        ),
                    ));
                }
            }

            if !metrics.contains(&metric) {
                metrics.push(metric);
            }
        }

        if metrics.is_empty() {
            return Err(("metric", "Choisis une métrique dans la liste.".to_owned()));
        }

        Ok(metrics)
    }

    /// The side where things get worse, both thresholds, and the top of the scale.
    #[allow(clippy::type_complexity)]
    fn scale(&self) -> Result<(Option<AlertOperator>, Option<f64>, Option<f64>, Option<f64>), Refusal> {
        // A table holds several units: it has no scale.
        if self.kind == PanelKind::Table {
            return Ok((None, None, None, None));
        }

        let warn_at = number("warn_at", &self.warn_at)?;
        let bad_at = number("bad_at", &self.bad_at)?;
        let maximum = number("maximum", &self.maximum)?;
        let worse = self.worse.unwrap_or(AlertOperator::Above);

        if let (Some(warn_at), Some(bad_at)) = (warn_at, bad_at)
            && !worse.matches(bad_at, warn_at)
        {
            return Err((
                "bad_at",
                match worse {
                    AlertOperator::Above => "Le seuil rouge doit être au-dessus du seuil orange.",
                    AlertOperator::Below => "Le seuil rouge doit être en dessous du seuil orange.",
                }
                .to_owned(),
            ));
        }

        if maximum.is_some_and(|maximum| maximum <= 0.0) {
            return Err(("maximum", "Le maximum doit être plus grand que 0.".to_owned()));
        }

        Ok((Some(worse), warn_at, bad_at, maximum))
    }
}

/// The servers that a panel keeps to itself, or None when it follows the choice at the top of the page.
pub(super) async fn scope_of(text: &str, rights: &Rights) -> laravel::Result<Result<Option<String>, Refusal>> {
    if text == FOLLOWS {
        return Ok(Ok(None));
    }

    let Some(scope) = Scope::parse(text) else {
        return Ok(Err(("scope", "Choisis au moins un serveur.".to_owned())));
    };

    Ok(if scope::is_offered(&scope, rights).await? {
        Ok(Some(scope.value()))
    } else {
        Err(("scope", scope::gone(&scope).to_owned()))
    })
}

/// The text of a field, or None when it was left empty.
fn filled(field: &Option<String>) -> Option<String> {
    field
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn number(name: &'static str, field: &Option<String>) -> Result<Option<f64>, Refusal> {
    match filled(field) {
        None => Ok(None),
        Some(text) => format::decimal(&text)
            .map(Some)
            .ok_or_else(|| (name, "Écris un nombre, ou laisse vide.".to_owned())),
    }
}

#[laravel::query]
pub struct NewPanel {
    kind: Option<PanelKind>,
}

/// What the form is filled with.
#[derive(Serialize)]
struct PanelFields {
    id: Option<i64>,
    kind: PanelKind,
    title: Option<String>,
    scope: String,
    height: i64,
    #[serde(flatten)]
    settings: PanelSettings,
}

pub async fn create(
    dashboard: Dashboard,
    Authenticated(user): Authenticated<User>,
    rights: Rights,
    Query(query): Query<NewPanel>,
) -> laravel::Result<View> {
    dashboards::ensure_changeable(&dashboard, &user)?;
    ensure_room(&dashboard).await?;
    let kind = query.kind.unwrap_or(PanelKind::Chart);
    let settings = PanelSettings {
        metrics: vec!["cpu.usage".to_owned()],
        ..PanelSettings::default()
    };

    form(&dashboard, None, kind, None, settings, kind.default_size().1, &rights).await
}

pub async fn store(
    dashboard: Dashboard,
    Authenticated(user): Authenticated<User>,
    rights: Rights,
    Valid(input): Valid<PanelForm>,
) -> laravel::Result<Redirect> {
    dashboards::ensure_changeable(&dashboard, &user)?;
    ensure_room(&dashboard).await?;
    let settings = accepted(&input, &rights).await?;
    let panel = add(
        &dashboard,
        input.kind,
        input.title(),
        settings,
        input.kind.default_size(),
    )
    .await?;

    back_to(&dashboard, &panel)
}

pub async fn edit(
    dashboard: Dashboard,
    panel: DashboardPanel,
    Authenticated(user): Authenticated<User>,
    rights: Rights,
) -> laravel::Result<View> {
    ensure_belongs(&panel, &dashboard)?;
    dashboards::ensure_changeable(&dashboard, &user)?;

    form(
        &dashboard,
        Some(panel.id),
        panel.kind,
        panel.title,
        panel.settings,
        panel.height,
        &rights,
    )
    .await
}

pub async fn update(
    dashboard: Dashboard,
    mut panel: DashboardPanel,
    Authenticated(user): Authenticated<User>,
    rights: Rights,
    Valid(input): Valid<PanelForm>,
) -> laravel::Result<Redirect> {
    ensure_belongs(&panel, &dashboard)?;
    dashboards::ensure_changeable(&dashboard, &user)?;
    let settings = accepted(&input, &rights).await?;

    update!(panel {
        kind: input.kind,
        title: input.title(),
        settings,
    })
    .await?;

    back_to(&dashboard, &panel)
}

pub async fn destroy(
    dashboard: Dashboard,
    panel: DashboardPanel,
    Authenticated(user): Authenticated<User>,
) -> laravel::Result<Redirect> {
    ensure_belongs(&panel, &dashboard)?;
    dashboards::ensure_changeable(&dashboard, &user)?;

    db::transaction(async |_| {
        panel.delete().await?;
        dashboard_layouts::tidy(&dashboard).await
    })
    .await?;

    Ok(redirect!(dashboards::show, dashboard.id)
        .with_query([("edit", "1")])
        .with("status", "Panneau supprimé."))
}

/// Puts a panel where there is room for it.
pub(super) async fn add(
    dashboard: &Dashboard,
    kind: PanelKind,
    title: Option<String>,
    settings: PanelSettings,
    size: (i64, i64),
) -> laravel::Result<DashboardPanel> {
    let cells: Vec<_> = dashboards::panels_of(dashboard)
        .await?
        .iter()
        .map(DashboardPanel::cell)
        .collect();
    let cell = grid::first_free(&cells, size);

    create!(DashboardPanel {
        dashboard_id: dashboard.id,
        kind,
        title,
        settings,
        x: cell.x,
        y: cell.y,
        width: cell.width,
        height: cell.height,
    })
    .await
}

/// To the dashboard, still open for changes, at the panel.
pub(super) fn back_to(dashboard: &Dashboard, panel: &DashboardPanel) -> laravel::Result<Redirect> {
    Ok(redirect!(dashboards::show, dashboard.id)
        .with_query([("edit", "1")])
        .with_fragment(format!("panel-{}", panel.id)))
}

pub(super) fn ensure_belongs(panel: &DashboardPanel, dashboard: &Dashboard) -> laravel::Result<()> {
    if panel.dashboard_id != dashboard.id {
        laravel::abort!(404);
    }

    Ok(())
}

pub(super) async fn ensure_room(dashboard: &Dashboard) -> laravel::Result<()> {
    let count = DashboardPanel::query()
        .filter(DashboardPanel::dashboard_id.eq(dashboard.id))
        .count()
        .await?;

    if count as usize >= DashboardPanel::MAX_PER_DASHBOARD {
        laravel::abort!(403, "Ce tableau est plein : il contient déjà 40 panneaux.");
    }

    Ok(())
}

pub(super) async fn accepted(input: &PanelForm, rights: &Rights) -> laravel::Result<PanelSettings> {
    match input.settings(rights).await? {
        Ok(settings) => Ok(settings),
        Err((field, message)) => invalid!(String::from(field) => message),
    }
}

/// What the form describes, or why it cannot be drawn yet.
pub(super) async fn draft(
    input: &PanelForm,
    rights: &Rights,
) -> laravel::Result<Result<(PanelKind, Option<String>, PanelSettings), String>> {
    Ok(input
        .settings(rights)
        .await?
        .map(|settings| (input.kind, input.title(), settings))
        .map_err(|(_, message)| message))
}

async fn form(
    dashboard: &Dashboard,
    id: Option<i64>,
    kind: PanelKind,
    title: Option<String>,
    settings: PanelSettings,
    height: i64,
    rights: &Rights,
) -> laravel::Result<View> {
    let monitors: Vec<_> = Monitor::query()
        .filter(rights.monitors())
        .order_by(Monitor::name)
        .get()
        .await?
        .into_iter()
        .map(|monitor| (monitor.id, monitor.name))
        .collect();
    let panel = PanelFields {
        id,
        kind,
        title,
        scope: settings.scope.clone().unwrap_or_else(|| FOLLOWS.to_owned()),
        height,
        settings,
    };

    Ok(view(
        "dashboards.panel-form",
        data! {
            dashboard,
            panel,
            kinds => PanelKind::ALL.map(|kind| (kind, kind.label(), kind.icon())),
            metrics => MetricCatalog::of(rights).await?.choices_with_units(),
            scopes => scope::choices(rights).await?,
            monitors,
            line_choices => Combine::ALL.map(|combine| (combine, combine.label())),
            // A single number cannot be one for each.
            figure_choices => Combine::ALL
                .into_iter()
                .filter(|combine| *combine != Combine::Each)
                .map(|combine| (combine, combine.label()))
                .collect::<Vec<_>>(),
            calculations => Calculation::ALL.map(|calculation| (calculation, calculation.label())),
            operators => AlertOperator::ALL.map(|operator| (operator, operator.label())),
        },
    ))
}
