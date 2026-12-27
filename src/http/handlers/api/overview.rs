use laravel::prelude::*;
use serde::Serialize;

use crate::models::{Monitor, Problem, Server, ServerStatus, Severity};
use crate::support::collector;
use crate::support::fleet_summary::FleetSummary;
use crate::support::rights::Rights;

#[derive(Serialize)]
pub struct Overview {
    servers: FleetSummary,
    monitors: MonitorCounts,
    open_problems: ProblemCounts,
    /// Whether the figures are being refreshed every minute.
    collector_is_running: bool,
}

#[derive(Serialize)]
struct MonitorCounts {
    online: usize,
    offline: usize,
    pending: usize,
}

#[derive(Serialize)]
struct ProblemCounts {
    critical: u64,
    warning: u64,
    info: u64,
}

pub async fn show(rights: Rights) -> laravel::Result<Json<Overview>> {
    let servers = Server::query().filter(rights.servers()).get().await?;
    let monitors = Monitor::query()
        .filter(Monitor::is_enabled.eq(true))
        .filter(rights.monitors())
        .get()
        .await?;
    let monitors_that_are = |status| monitors.iter().filter(|monitor| monitor.status == status).count();

    Ok(Json(Overview {
        servers: FleetSummary::of(&servers),
        monitors: MonitorCounts {
            online: monitors_that_are(ServerStatus::Online),
            offline: monitors_that_are(ServerStatus::Offline),
            pending: monitors_that_are(ServerStatus::Pending),
        },
        open_problems: ProblemCounts {
            critical: open_problems(Severity::Critical, &rights).await?,
            warning: open_problems(Severity::Warning, &rights).await?,
            info: open_problems(Severity::Info, &rights).await?,
        },
        collector_is_running: collector::is_running().await?,
    }))
}

async fn open_problems(severity: Severity, rights: &Rights) -> laravel::Result<u64> {
    Problem::query()
        .filter(Problem::is_open())
        .filter(rights.problems())
        .filter(Problem::severity.eq(severity))
        .count()
        .await
}
