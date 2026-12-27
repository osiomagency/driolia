use laravel::prelude::*;
use laravel::view::View;
use serde::Serialize;

use crate::models::Server;
use crate::monitoring::history::History;
use crate::monitoring::metric_catalog::MetricCatalog;
use crate::monitoring::server_charts::MAX_LINES;
use crate::support::chart::Summary;
use crate::support::rights::Rights;
use crate::support::time_range::TimeRange;

const DEFAULT_METRIC: &str = "cpu.usage";

/// Compared on every row of the ranking, so there is no point in picking them.
const AVAILABILITY_GROUP: &str = "Disponibilité";

#[laravel::query]
pub struct Comparison {
    metric: Option<String>,
    #[default]
    range: TimeRange,
}

#[derive(Serialize)]
struct Row {
    server_id: i64,
    label: String,
    #[serde(skip)]
    key: String,
    summary: Summary,
    /// The share of the period during which the server answered.
    availability: Option<f64>,
}

/// Compare one metric across every server over a period.
pub async fn index(rights: Rights, Query(comparison): Query<Comparison>) -> laravel::Result<View> {
    let range = comparison.range;
    let catalog = MetricCatalog::of(&rights).await?;
    let mut choices = catalog.choices(false);
    choices.retain(|group| group.label != AVAILABILITY_GROUP);

    let metric = comparison
        .metric
        .filter(|metric| {
            choices
                .iter()
                .any(|group| group.options.iter().any(|(value, _)| value == metric))
        })
        .unwrap_or_else(|| DEFAULT_METRIC.to_owned());
    let metric = catalog.describe(&metric);

    let servers = Server::query()
        .filter(Server::last_seen_at.is_not_null())
        .filter(rights.servers())
        .order_by(Server::name)
        .get()
        .await?;
    let histories = History::of_servers(&servers, &[&metric.key, "up"], range, range.overview_resolution()).await?;

    let mut rows: Vec<Row> = servers
        .iter()
        .flat_map(|server| rows_of(server, &histories[&server.id], &metric.key, &catalog))
        .collect();
    rows.sort_by(|left, right| right.summary.average.total_cmp(&left.summary.average));

    let lines: Vec<_> = rows
        .iter()
        .take(MAX_LINES)
        .map(|row| (row.label.clone(), &histories[&row.server_id], row.key.clone()))
        .collect();
    let chart = History::compare(&lines, metric.unit, None);

    Ok(view("analytics.index", data! { choices, metric, range, rows, chart }))
}

/// One row per instance of the metric: a server with two disks takes two places in the ranking.
fn rows_of(server: &Server, history: &History, metric: &str, catalog: &MetricCatalog) -> Vec<Row> {
    let availability = history.summary("up").map(|summary| summary.average);

    history
        .keys_of(metric)
        .into_iter()
        .filter_map(|key| {
            let label = match catalog.describe(&key).instance {
                Some(instance) => format!("{} {instance}", server.name),
                None => server.name.clone(),
            };

            Some(Row {
                server_id: server.id,
                label,
                summary: history.summary(&key)?,
                key,
                availability,
            })
        })
        .collect()
}
