//! The history of several servers and monitors at once, so that a dashboard asks for each chart only once.

use std::collections::{HashMap, HashSet};

use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::invalid;
use serde::Serialize;

use super::check_parameters;
use super::history::{Series, Span, series_of, split_list, window};
use crate::models::{Monitor, Server};
use crate::monitoring::history::History;
use crate::monitoring::metric_catalog::MetricCatalog;
use crate::support::rights::Rights;
use crate::support::time_range::TimeRange;

const MAX_SOURCES: usize = 50;
const MAX_METRICS: usize = 20;

#[laravel::query]
#[derive(Serialize)]
pub struct Filters {
    /// Identifiers separated by commas.
    servers: Option<String>,
    monitors: Option<String>,
    /// Keys separated by commas. A key without its instance stands for all of them.
    metrics: Option<String>,
    range: Option<TimeRange>,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    points: Option<i64>,
}

#[derive(Serialize)]
pub struct Histories {
    #[serde(flatten)]
    span: Span,
    servers: Vec<SourceHistory>,
    monitors: Vec<SourceHistory>,
}

#[derive(Serialize)]
struct SourceHistory {
    id: i64,
    name: String,
    series: Vec<Series>,
}

/// Identifiers that no longer exist, or that the role does not see, are left out: a dashboard outlives
/// the servers it was made for.
pub async fn index(
    rights: Rights,
    Query(filters): Query<Filters>,
    request: Request,
) -> laravel::Result<Json<Histories>> {
    check_parameters(&request, &filters)?;

    let Some(server_ids) = ids(filters.servers.as_deref()) else {
        invalid!(servers => "Valeur non valide.");
    };
    let Some(monitor_ids) = ids(filters.monitors.as_deref()) else {
        invalid!(monitors => "Valeur non valide.");
    };
    let metrics = split_list(filters.metrics.as_deref().unwrap_or_default());

    if server_ids.is_empty() && monitor_ids.is_empty() {
        invalid!(servers => "Indique au moins un serveur ou une sonde.");
    }

    if server_ids.len() + monitor_ids.len() > MAX_SOURCES {
        invalid!(servers => format!("Demande au plus {MAX_SOURCES} serveurs et sondes à la fois."));
    }

    if metrics.is_empty() {
        invalid!(metrics => "Indique au moins une métrique.");
    }

    if metrics.len() > MAX_METRICS {
        invalid!(metrics => format!("Demande au plus {MAX_METRICS} métriques à la fois."));
    }

    let (window, span) = window(filters.range, filters.from, filters.to, filters.points)?;
    let servers = Server::query()
        .filter(Server::id.is_in(server_ids))
        .filter(rights.servers())
        .order_by(Server::name)
        .order_by(Server::id)
        .get()
        .await?;
    let monitors = Monitor::query()
        .filter(Monitor::id.is_in(monitor_ids))
        .filter(rights.monitors())
        .order_by(Monitor::name)
        .order_by(Monitor::id)
        .get()
        .await?;
    let server_histories = History::read_servers(&servers, &metrics, window).await?;
    let monitor_histories = History::read_monitors(&monitors, &metrics, window).await?;
    let catalog = MetricCatalog::load().await?;

    Ok(Json(Histories {
        span,
        servers: describe(
            &catalog,
            &server_histories,
            servers.into_iter().map(|server| (server.id, server.name)),
        )?,
        monitors: describe(
            &catalog,
            &monitor_histories,
            monitors.into_iter().map(|monitor| (monitor.id, monitor.name)),
        )?,
    }))
}

fn describe(
    catalog: &MetricCatalog,
    histories: &HashMap<i64, History>,
    sources: impl Iterator<Item = (i64, String)>,
) -> laravel::Result<Vec<SourceHistory>> {
    sources
        .map(|(id, name)| {
            Ok(SourceHistory {
                id,
                name,
                series: series_of(catalog, &histories[&id], |_| true)?,
            })
        })
        .collect()
}

/// None when one of them is not an identifier.
fn ids(list: Option<&str>) -> Option<HashSet<i64>> {
    split_list(list.unwrap_or_default())
        .into_iter()
        .map(|id| id.parse().ok())
        .collect()
}
