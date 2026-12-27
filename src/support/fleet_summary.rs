use serde::Serialize;

use crate::models::{Server, ServerStatus};
use crate::support::format;

/// Adds up what the servers of the panel offer and use. Only servers that answer
/// count towards the totals: the last figures of the others may be long outdated.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FleetSummary {
    pub online: usize,
    pub offline: usize,
    pub pending: usize,
    pub cores: i64,
    pub cpu_percent: i64,
    pub memory_used: f64,
    pub memory_total: f64,
    pub memory_percent: i64,
    pub disk_used: f64,
    pub disk_total: f64,
    pub disk_percent: i64,
}

impl FleetSummary {
    pub fn of(servers: &[Server]) -> Self {
        let online: Vec<&Server> = servers.iter().filter(|server| server.is_online()).collect();
        let count = |status| servers.iter().filter(|server| server.status == status).count();
        let total = |metric: &str| online.iter().filter_map(|server| server.metric(metric)).sum();
        let filesystems: Vec<_> = online.iter().flat_map(|server| server.filesystems()).collect();
        let cores: i64 = online.iter().map(|server| server.cores()).sum();
        let busy_cores: f64 = online
            .iter()
            .map(|server| server.cores() as f64 * server.metric("cpu.usage").unwrap_or(0.0) / 100.0)
            .sum();

        let (memory_used, memory_total) = (total("memory.used"), total("memory.total"));
        let disk_used = filesystems.iter().map(|filesystem| filesystem.used).sum();
        let disk_total = filesystems.iter().map(|filesystem| filesystem.total).sum();

        Self {
            online: online.len(),
            offline: count(ServerStatus::Offline),
            pending: count(ServerStatus::Pending),
            cores,
            cpu_percent: format::percent(busy_cores, cores as f64),
            memory_used,
            memory_total,
            memory_percent: format::percent(memory_used, memory_total),
            disk_used,
            disk_total,
            disk_percent: format::percent(disk_used, disk_total),
        }
    }
}
