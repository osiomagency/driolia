use laravel::prelude::*;

use super::List;
use crate::monitoring::metric_catalog::{MetricCatalog, MetricDescription};
use crate::support::rights::Rights;

/// What each metric key means and what it is counted in.
pub async fn index(rights: Rights) -> laravel::Result<Json<List<MetricDescription>>> {
    Ok(List::json(MetricCatalog::of(&rights).await?.all()))
}
