use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::validation::invalid;
use laravel::view::View;
use serde::Serialize;

use crate::models::{AlertRule, CustomMetric};
use crate::support::rights::Rights;
use crate::support::scope::{self, KnownScope, Scope, ScopeNames};
use crate::support::units::Unit;

#[laravel::input(fills = CustomMetric)]
#[validate(authenticated)]
pub struct CustomMetricForm {
    #[validate(
        required.message("Donne un nom à cette métrique."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    name: String,
    #[validate(
        required.message("Indique la commande qui affiche la valeur."),
        max_length(4000).message("La commande ne peut pas dépasser 4000 caractères."),
    )]
    command: String,
    #[validate(required.message("Choisis une unité."), invalid = "Choisis une unité.")]
    unit: Unit,
    #[fill(skip)]
    #[validate(required.message("Choisis au moins un serveur."), KnownScope)]
    scope: String,
}

impl CustomMetricForm {
    async fn scope(&self, rights: &Rights) -> laravel::Result<Scope> {
        let Some(scope) = Scope::parse(&self.scope) else {
            invalid!(scope => "Choisis au moins un serveur.");
        };

        if !rights.reaches(&scope).await? {
            invalid!(scope => scope::out_of_reach(&scope));
        }

        Ok(scope)
    }
}

#[derive(Serialize)]
struct MetricRow {
    id: i64,
    name: String,
    command: String,
    /// None when it is read everywhere.
    scope_name: Option<String>,
}

#[derive(Serialize)]
struct MetricFields {
    id: Option<i64>,
    name: Option<String>,
    command: Option<String>,
    unit: Unit,
    scope: String,
}

pub async fn index(rights: Rights) -> laravel::Result<View> {
    let names = ScopeNames::load_for(&rights).await?;
    let metrics: Vec<_> = CustomMetric::query()
        .filter(rights.custom_metrics())
        .order_by(CustomMetric::name)
        .get()
        .await?
        .into_iter()
        .map(|metric| MetricRow {
            id: metric.id,
            scope_name: (!metric.scope.is_everything()).then(|| names.describe(&metric.scope)),
            name: metric.name,
            command: metric.command,
        })
        .collect();

    Ok(view("alerts.custom-metrics", data! { metrics }))
}

pub async fn create(rights: Rights) -> laravel::Result<View> {
    let fields = MetricFields {
        id: None,
        name: None,
        command: None,
        unit: Unit::Count,
        // Whoever does not see every server has to choose.
        scope: if rights.is_limited() {
            String::new()
        } else {
            Scope::everything().value()
        },
    };

    form(fields, &rights).await
}

pub async fn store(rights: Rights, Valid(input): Valid<CustomMetricForm>) -> laravel::Result<Redirect> {
    let scope = input.scope(&rights).await?;

    let limits = rights.command_limits();
    let metric = create!(CustomMetric {
        is_limited: limits.is_limited,
        blocked_commands: limits.blocked,
        scope,
        ..input
    })
    .await?;

    Ok(redirect!(index).with(
        "status",
        format!(
            "Métrique « {} » ajoutée. Sa première valeur arrive dans la minute.",
            metric.name
        ),
    ))
}

pub async fn edit(metric: CustomMetric, rights: Rights) -> laravel::Result<View> {
    let fields = MetricFields {
        id: Some(metric.id),
        name: Some(metric.name),
        command: Some(metric.command),
        unit: metric.unit,
        scope: metric.scope.value(),
    };

    form(fields, &rights).await
}

pub async fn update(
    mut metric: CustomMetric,
    rights: Rights,
    Valid(input): Valid<CustomMetricForm>,
) -> laravel::Result<Redirect> {
    let scope = input.scope(&rights).await?;

    let limits = rights.command_limits();
    update!(metric {
        is_limited: limits.is_limited,
        blocked_commands: limits.blocked,
        scope,
        ..input
    })
    .await?;

    Ok(redirect!(index).with("status", format!("Métrique « {} » enregistrée.", metric.name)))
}

pub async fn destroy(metric: CustomMetric) -> laravel::Result<Redirect> {
    let status = format!("Métrique « {} » supprimée, avec ses règles d'alerte.", metric.name);
    let rules = AlertRule::query()
        .filter(AlertRule::metric.eq(metric.metric_key()))
        .get()
        .await?;

    for rule in rules {
        rule.close_problems().await?;
        rule.delete().await?;
    }

    metric.delete().await?;

    Ok(redirect!(index).with("status", status))
}

async fn form(metric: MetricFields, rights: &Rights) -> laravel::Result<View> {
    let scopes = scope::choices(rights).await?;
    let units = Unit::ALL.map(|unit| (unit, unit.label()));

    Ok(view("alerts.custom-metric-form", data! { metric, scopes, units }))
}
