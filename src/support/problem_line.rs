use laravel::db::Builder;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::http::handlers::{monitors, servers};
use crate::models::{Problem, Severity};

/// A problem as `ui.problem_list` shows it.
#[derive(Clone, Debug, Serialize)]
pub struct ProblemLine {
    pub id: i64,
    pub severity: Severity,
    pub title: String,
    pub detail: Option<String>,
    pub source_name: String,
    pub source_url: String,
    pub breached_since: Timestamp,
    pub acknowledged_at: Option<Timestamp>,
}

impl ProblemLine {
    /// The `server` and `monitor` relationships must be loaded.
    pub fn of(problem: &Problem) -> laravel::Result<Self> {
        let (source_name, source_url) = match (problem.server.as_ref(), problem.monitor.as_ref()) {
            (Some(server), _) => (server.name.clone(), laravel::url::route(servers::show, server.id)?),
            (None, Some(monitor)) => (monitor.name.clone(), laravel::url::route(monitors::show, monitor.id)?),
            (None, None) => (String::new(), String::new()),
        };

        Ok(Self {
            id: problem.id,
            severity: problem.severity,
            title: problem.title(),
            detail: problem.detail.clone(),
            source_name,
            source_url,
            breached_since: problem.breached_since,
            acknowledged_at: problem.acknowledged_at,
        })
    }
}

/// The open problems with what a `ProblemLine` needs, the most serious first, then the oldest.
pub fn open_problems() -> Builder<Problem> {
    Problem::query()
        .with((Problem::server, Problem::monitor))
        .filter(Problem::is_open())
        .in_order_of(Problem::severity, [Severity::Critical, Severity::Warning])
        .order_by(Problem::opened_at)
        .order_by(Problem::id)
}
