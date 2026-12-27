use std::collections::HashMap;

use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{Rule, Rules, invalid};
use laravel::view::View;
use serde::Serialize;

use crate::models::{
    MetricSample, Monitor, MonitorType, Problem, ProblemState, Resolution, Server, ServerStatus, Severity,
};
use crate::monitoring::history::History;
use crate::monitoring::monitor_checker;
use crate::support::chart::Chart;
use crate::support::rights::Rights;
use crate::support::time_range::TimeRange;
use crate::support::units::Unit;

const LATENCY: &str = "probe.latency";
const CERTIFICATE_DAYS: &str = "probe.certificate_days";

#[laravel::input(fills = Monitor)]
#[validate(authenticated, rules = Self::rules)]
pub struct MonitorForm {
    #[validate(
        required.message("Donne un nom à cette sonde."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    name: String,
    #[serde(rename = "type")]
    #[validate(
        required.message("Choisis ce que la sonde vérifie."),
        invalid = "Choisis ce que la sonde vérifie.",
    )]
    kind: MonitorType,
    #[validate(
        required.message("Indique ce que la sonde doit appeler."),
        max_length(2048).message("L'adresse est trop longue."),
    )]
    target: String,
    #[validate(
        exists(Server::id).message("Ce serveur n'existe plus."),
        invalid = "Ce serveur n'existe plus.",
    )]
    server_id: Option<i64>,
    #[validate(invalid = "Le code HTTP attendu doit être compris entre 100 et 599.")]
    expected_status: Option<i64>,
    expected_text: Option<String>,
    #[serde(default)]
    is_enabled: bool,
}

impl MonitorForm {
    async fn rules(&self, _request: &Request, rules: Rules) -> laravel::Result<Rules> {
        if self.kind == MonitorType::Tcp {
            let address = Rule::regex(r"\A(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.\-]+):\d{1,5}\z")?
                .message("L'adresse doit être de la forme hôte:port, par exemple db.exemple.fr:5432.");

            return Ok(rules.field("target", [address]));
        }

        Ok(rules
            .field(
                "target",
                [Rule::url(["http", "https"]).message("L'adresse doit commencer par http:// ou https://.")],
            )
            .field(
                "expected_status",
                [Rule::between(100, 599).message("Le code HTTP attendu doit être compris entre 100 et 599.")],
            )
            .field(
                "expected_text",
                [Rule::max_length(255).message("Le texte attendu ne peut pas dépasser 255 caractères.")],
            ))
    }

    /// A monitor without a server belongs to the whole panel.
    async fn check_server(&self, rights: &Rights) -> laravel::Result<()> {
        if !rights.reaches_server(self.server_id).await? {
            invalid!(server_id => "Choisis un des serveurs de ton rôle.");
        }

        Ok(())
    }

    /// A port has no page to expect anything from.
    fn without_useless_expectations(mut self) -> Self {
        if self.kind == MonitorType::Tcp {
            self.expected_status = None;
            self.expected_text = None;
        }

        self
    }
}

#[laravel::query]
pub struct NewMonitor {
    server: Option<i64>,
}

#[laravel::query]
pub struct Period {
    #[default]
    range: TimeRange,
}

#[derive(Serialize)]
struct MonitorRow {
    id: i64,
    name: String,
    target: String,
    is_enabled: bool,
    status: ServerStatus,
    /// The share of the last hour it answered, between 0 and 1.
    availability: Option<f64>,
    latency: Option<f64>,
    latency_chart: Chart,
    certificate_days: Option<f64>,
}

#[derive(Serialize)]
struct MonitorFields {
    id: Option<i64>,
    name: Option<String>,
    kind: MonitorType,
    target: Option<String>,
    expected_status: Option<i64>,
    expected_text: Option<String>,
    server_id: Option<i64>,
    is_enabled: bool,
}

#[derive(Serialize)]
struct MonitorDetails {
    id: i64,
    name: String,
    target: String,
    is_enabled: bool,
    status: ServerStatus,
    last_error: Option<String>,
    last_checked_at: Option<Timestamp>,
    latency: Option<f64>,
    certificate_days: Option<f64>,
}

#[derive(Serialize)]
struct Incident {
    severity: Severity,
    title: String,
    detail: Option<String>,
    is_open: bool,
    duration: f64,
    opened_at: Option<Timestamp>,
}

pub async fn index(rights: Rights) -> laravel::Result<View> {
    let monitors = Monitor::query()
        .filter(rights.monitors())
        .order_by(Monitor::name)
        .order_by(Monitor::id)
        .get()
        .await?;
    let samples = samples_of_last_hour(&monitors).await?;
    let monitors: Vec<_> = monitors
        .into_iter()
        .map(|monitor| {
            let history = History::of_last_hour(samples.get(&monitor.id).map_or(&[], Vec::as_slice));

            MonitorRow {
                availability: history.summary("probe.up").map(|summary| summary.average),
                latency: monitor.metric(LATENCY),
                latency_chart: history.chart(&[(LATENCY, "Temps de réponse")], Unit::Milliseconds, None),
                certificate_days: monitor.metric(CERTIFICATE_DAYS),
                id: monitor.id,
                name: monitor.name,
                target: monitor.target,
                is_enabled: monitor.is_enabled,
                status: monitor.status,
            }
        })
        .collect();

    Ok(view("monitors.index", data! { monitors }))
}

pub async fn create(rights: Rights, Query(query): Query<NewMonitor>) -> laravel::Result<View> {
    let fields = MonitorFields {
        id: None,
        name: None,
        kind: MonitorType::Http,
        target: None,
        expected_status: None,
        expected_text: None,
        server_id: query.server,
        is_enabled: true,
    };

    form(fields, &rights).await
}

pub async fn store(rights: Rights, Valid(input): Valid<MonitorForm>) -> laravel::Result<Redirect> {
    input.check_server(&rights).await?;
    let input = input.without_useless_expectations();
    let mut monitor = create!(Monitor { ..input }).await?;

    if monitor.is_enabled {
        monitor_checker::check(&mut monitor).await?;
    }

    Ok(redirect!(show, monitor.id))
}

pub async fn show(monitor: Monitor, Query(period): Query<Period>) -> laravel::Result<View> {
    let range = period.range;
    let history = History::of((&monitor).into(), range, None).await?;
    let incidents: Vec<_> = Problem::query()
        .filter(Problem::monitor_id.eq(monitor.id))
        .filter(Problem::opened_at.is_not_null())
        .order_by(Problem::opened_at.desc())
        .limit(20)
        .get()
        .await?
        .into_iter()
        .map(|problem| Incident {
            severity: problem.severity,
            title: problem.title(),
            is_open: problem.state == ProblemState::Open,
            duration: problem.duration_in_seconds() as f64,
            opened_at: problem.opened_at,
            detail: problem.detail,
        })
        .collect();

    Ok(view(
        "monitors.show",
        data! {
            range,
            latency_chart => history.chart(&[(LATENCY, "Temps de réponse")], Unit::Milliseconds, None),
            availability => history.summary("probe.up").map(|summary| summary.average),
            incidents,
            monitor => MonitorDetails {
                latency: monitor.metric(LATENCY),
                certificate_days: monitor.metric(CERTIFICATE_DAYS),
                id: monitor.id,
                name: monitor.name,
                target: monitor.target,
                is_enabled: monitor.is_enabled,
                status: monitor.status,
                last_error: monitor.last_error,
                last_checked_at: monitor.last_checked_at,
            },
        },
    ))
}

pub async fn edit(monitor: Monitor, rights: Rights) -> laravel::Result<View> {
    let fields = MonitorFields {
        id: Some(monitor.id),
        name: Some(monitor.name),
        kind: monitor.kind,
        target: Some(monitor.target),
        expected_status: monitor.expected_status,
        expected_text: monitor.expected_text,
        server_id: monitor.server_id,
        is_enabled: monitor.is_enabled,
    };

    form(fields, &rights).await
}

pub async fn update(
    mut monitor: Monitor,
    rights: Rights,
    Valid(input): Valid<MonitorForm>,
) -> laravel::Result<Redirect> {
    input.check_server(&rights).await?;
    let input = input.without_useless_expectations();
    update!(monitor { ..input }).await?;

    Ok(redirect!(show, monitor.id).with("status", "Sonde enregistrée."))
}

pub async fn destroy(monitor: Monitor) -> laravel::Result<Redirect> {
    let status = format!("La sonde {} est supprimée, avec son historique.", monitor.name);
    monitor.delete().await?;

    Ok(redirect!(index).with("status", status))
}

async fn form(monitor: MonitorFields, rights: &Rights) -> laravel::Result<View> {
    let servers: Vec<_> = Server::query()
        .filter(rights.servers())
        .order_by(Server::name)
        .get()
        .await?
        .into_iter()
        .map(|server| (server.id, server.name))
        .collect();
    let types = [MonitorType::Http, MonitorType::Tcp].map(|kind| (kind, kind.label()));

    Ok(view("monitors.form", data! { monitor, servers, types }))
}

/// The samples behind the small charts, oldest first, by monitor.
async fn samples_of_last_hour(monitors: &[Monitor]) -> laravel::Result<HashMap<i64, Vec<MetricSample>>> {
    let samples = MetricSample::query()
        .filter(MetricSample::monitor_id.is_in(monitors.iter().map(|monitor| monitor.id)))
        .filter(MetricSample::at_resolution(Resolution::Minute))
        .filter(MetricSample::recorded_at.ge(laravel::now().timestamp() - 1.hour()))
        .order_by(MetricSample::recorded_at)
        .get()
        .await?;
    let mut by_monitor: HashMap<i64, Vec<MetricSample>> = HashMap::new();

    for sample in samples {
        by_monitor
            .entry(sample.monitor_id.unwrap_or_default())
            .or_default()
            .push(sample);
    }

    Ok(by_monitor)
}
