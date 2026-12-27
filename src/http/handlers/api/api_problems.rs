use laravel::pagination::Paginator;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;

use super::{check_parameters, per_page};
use crate::models::{AlertOperator, Problem, ProblemState, Severity};
use crate::support::rights::Rights;

#[laravel::query]
#[derive(Serialize)]
pub struct Filters {
    state: Option<ProblemState>,
    severity: Option<Severity>,
    server: Option<i64>,
    monitor: Option<i64>,
    /// Only what started, or ended, since then.
    since: Option<Timestamp>,
    per_page: Option<u64>,
}

#[derive(Serialize)]
pub struct ProblemItem {
    id: i64,
    title: String,
    detail: Option<String>,
    severity: Severity,
    state: ProblemState,
    server_id: Option<i64>,
    monitor_id: Option<i64>,
    /// The name of the server or of the monitor.
    source: Option<String>,
    metric: String,
    operator: AlertOperator,
    threshold: f64,
    value: f64,
    started_at: Timestamp,
    opened_at: Option<Timestamp>,
    resolved_at: Option<Timestamp>,
    duration_seconds: i64,
    acknowledged_at: Option<Timestamp>,
    acknowledged_by: Option<String>,
    note: Option<String>,
}

impl From<Problem> for ProblemItem {
    /// The `server`, `monitor` and `acknowledger` relationships must be loaded.
    fn from(problem: Problem) -> Self {
        let server = problem.server.as_ref().map(|server| server.name.clone());
        let monitor = problem.monitor.as_ref().map(|monitor| monitor.name.clone());

        Self {
            id: problem.id,
            title: problem.title(),
            duration_seconds: problem.duration_in_seconds(),
            source: server.or(monitor),
            acknowledged_by: problem.acknowledger.as_ref().map(|user| user.name.clone()),
            detail: problem.detail,
            severity: problem.severity,
            state: problem.state,
            server_id: problem.server_id,
            monitor_id: problem.monitor_id,
            metric: problem.metric_key,
            operator: problem.operator,
            threshold: problem.threshold,
            value: problem.value,
            started_at: problem.breached_since,
            opened_at: problem.opened_at,
            resolved_at: problem.resolved_at,
            acknowledged_at: problem.acknowledged_at,
            note: problem.note,
        }
    }
}

/// The problems, the latest first. Those that have not lasted long enough to raise an alert only come when asked for.
pub async fn index(
    rights: Rights,
    Query(filters): Query<Filters>,
    request: Request,
) -> laravel::Result<Json<Paginator<ProblemItem>>> {
    check_parameters(&request, &filters)?;

    let states = match filters.state {
        Some(state) => vec![state],
        None => vec![ProblemState::Open, ProblemState::Resolved],
    };
    let mut problems = Problem::query()
        .with((Problem::server, Problem::monitor, Problem::acknowledger))
        .filter(rights.problems())
        .filter(Problem::state.is_in(states))
        .filter(Problem::severity.eq_if_some(filters.severity))
        .filter(Problem::server_id.eq_if_some(filters.server))
        .filter(Problem::monitor_id.eq_if_some(filters.monitor));

    if let Some(since) = filters.since {
        problems = problems.filter(Problem::breached_since.ge(since) | Problem::resolved_at.ge(since));
    }

    let problems = problems
        .latest(Problem::breached_since)
        .order_by(Problem::id.desc())
        .paginate(per_page(filters.per_page))
        .await?
        .with_query_string()
        .map(ProblemItem::from);

    Ok(Json(problems))
}

pub async fn show(problem: Problem) -> laravel::Result<Json<ProblemItem>> {
    let problem = Problem::query()
        .with((Problem::server, Problem::monitor, Problem::acknowledger))
        .filter(Problem::id.eq(problem.id))
        .sole()
        .await?;

    Ok(Json(problem.into()))
}
