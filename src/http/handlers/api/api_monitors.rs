use laravel::db;
use laravel::pagination::Paginator;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;

use super::{check_parameters, per_page};
use crate::models::{Monitor, MonitorType, Readings, ServerStatus};
use crate::support::rights::Rights;

#[laravel::query]
#[derive(Serialize)]
pub struct Filters {
    status: Option<ServerStatus>,
    server: Option<i64>,
    per_page: Option<u64>,
}

#[derive(Serialize)]
pub struct MonitorItem {
    id: i64,
    name: String,
    #[serde(rename = "type")]
    kind: MonitorType,
    target: String,
    expected_status: Option<i64>,
    expected_text: Option<String>,
    status: ServerStatus,
    is_enabled: bool,
    server_id: Option<i64>,
    metrics: db::Json<Readings>,
    last_error: Option<String>,
    last_checked_at: Option<Timestamp>,
    created_at: Timestamp,
}

impl From<Monitor> for MonitorItem {
    fn from(monitor: Monitor) -> Self {
        Self {
            id: monitor.id,
            name: monitor.name,
            kind: monitor.kind,
            target: monitor.target,
            expected_status: monitor.expected_status,
            expected_text: monitor.expected_text,
            status: monitor.status,
            is_enabled: monitor.is_enabled,
            server_id: monitor.server_id,
            metrics: monitor.metrics,
            last_error: monitor.last_error,
            last_checked_at: monitor.last_checked_at,
            created_at: monitor.created_at,
        }
    }
}

pub async fn index(
    rights: Rights,
    Query(filters): Query<Filters>,
    request: Request,
) -> laravel::Result<Json<Paginator<MonitorItem>>> {
    check_parameters(&request, &filters)?;

    let monitors = Monitor::query()
        .filter(rights.monitors())
        .filter(Monitor::status.eq_if_some(filters.status))
        .filter(Monitor::server_id.eq_if_some(filters.server))
        .order_by(Monitor::name)
        .order_by(Monitor::id)
        .paginate(per_page(filters.per_page))
        .await?
        .with_query_string()
        .map(MonitorItem::from);

    Ok(Json(monitors))
}

pub async fn show(monitor: Monitor) -> Json<MonitorItem> {
    Json(monitor.into())
}
