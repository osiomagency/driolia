use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::validation::invalid;
use laravel::view::View;
use serde::Serialize;

use crate::models::{AlertRule, CustomMetric, Server};
use crate::support::rights::Rights;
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
    #[validate(
        exists(Server::id).message("Ce serveur n'existe plus."),
        invalid = "Ce serveur n'existe plus.",
    )]
    server_id: Option<i64>,
}

impl CustomMetricForm {
    /// Without a server the command would run on all of them.
    async fn check_server(&self, rights: &Rights) -> laravel::Result<()> {
        if !rights.reaches_server(self.server_id).await? {
            invalid!(server_id => "Choisis un des serveurs de ton rôle.");
        }

        Ok(())
    }
}

#[derive(Serialize)]
struct MetricRow {
    id: i64,
    name: String,
    command: String,
    server_name: Option<String>,
}

#[derive(Serialize)]
struct MetricFields {
    id: Option<i64>,
    name: Option<String>,
    command: Option<String>,
    unit: Unit,
    server_id: Option<i64>,
}

pub async fn index(rights: Rights) -> laravel::Result<View> {
    let metrics: Vec<_> = CustomMetric::query()
        .with(CustomMetric::server)
        .filter(rights.custom_metrics())
        .order_by(CustomMetric::name)
        .get()
        .await?
        .into_iter()
        .map(|metric| MetricRow {
            id: metric.id,
            server_name: metric.server.as_ref().map(|server| server.name.clone()),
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
        server_id: None,
    };

    form(fields, &rights).await
}

pub async fn store(rights: Rights, Valid(input): Valid<CustomMetricForm>) -> laravel::Result<Redirect> {
    input.check_server(&rights).await?;

    let limits = rights.command_limits();
    let metric = create!(CustomMetric {
        is_limited: limits.is_limited,
        blocked_commands: limits.blocked,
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
        server_id: metric.server_id,
    };

    form(fields, &rights).await
}

pub async fn update(
    mut metric: CustomMetric,
    rights: Rights,
    Valid(input): Valid<CustomMetricForm>,
) -> laravel::Result<Redirect> {
    input.check_server(&rights).await?;

    let limits = rights.command_limits();
    update!(metric {
        is_limited: limits.is_limited,
        blocked_commands: limits.blocked,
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
    let servers: Vec<_> = Server::query()
        .filter(rights.servers())
        .order_by(Server::name)
        .get()
        .await?
        .into_iter()
        .map(|server| (server.id, server.name))
        .collect();
    let units = Unit::ALL.map(|unit| (unit, unit.label()));

    Ok(view("alerts.custom-metric-form", data! { metric, servers, units }))
}
