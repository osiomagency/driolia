use laravel::prelude::*;
use serde::Serialize;

use super::{List, Targets};
use crate::models::CustomMetric;
use crate::support::rights::Rights;
use crate::support::units::Unit;

#[derive(Serialize)]
pub struct CustomMetricItem {
    id: i64,
    /// Where to find its values among the metrics.
    key: String,
    name: String,
    command: String,
    unit: Unit,
    #[serde(flatten)]
    targets: Targets,
}

pub async fn index(rights: Rights) -> laravel::Result<Json<List<CustomMetricItem>>> {
    let metrics = CustomMetric::query()
        .filter(rights.custom_metrics())
        .order_by(CustomMetric::name)
        .get()
        .await?;

    Ok(List::json(metrics.into_iter().map(|metric| CustomMetricItem {
        id: metric.id,
        key: metric.metric_key(),
        name: metric.name,
        command: metric.command,
        unit: metric.unit,
        targets: Targets::of(&metric.scope),
    })))
}
