use laravel::auth::Authenticated;
use laravel::model::update;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::view::View;
use serde::Serialize;

use crate::config::panel::Panel;
use crate::models::{Problem, ProblemState, Server, Severity, User};
use crate::support::problem_line::ProblemLine;
use crate::support::rights::Rights;

#[laravel::query]
pub struct Filters {
    state: Option<ProblemState>,
    server: Option<i64>,
}

#[laravel::input]
#[validate(authenticated)]
pub struct Acknowledgement {
    #[validate(max_length(1000).message("La note ne peut pas dépasser 1000 caractères."))]
    note: Option<String>,
}

#[derive(Serialize)]
struct ProblemRow {
    line: ProblemLine,
    duration: f64,
    resolved_at: Option<Timestamp>,
    is_notified: bool,
    acknowledger_name: Option<String>,
    note: Option<String>,
}

pub async fn index(rights: Rights, Query(filters): Query<Filters>) -> laravel::Result<View> {
    let is_resolved = filters.state == Some(ProblemState::Resolved);
    let state = if is_resolved {
        ProblemState::Resolved
    } else {
        ProblemState::Open
    };
    let problems = Problem::query()
        .with((Problem::server, Problem::monitor, Problem::acknowledger))
        .filter(rights.problems())
        .filter(Problem::state.eq(state))
        .filter(Problem::server_id.eq_if_some(filters.server));
    let problems = if is_resolved {
        problems.latest(Problem::resolved_at)
    } else {
        problems
            .in_order_of(
                Problem::severity,
                [Severity::Critical, Severity::Warning, Severity::Info],
            )
            .order_by(Problem::opened_at)
    };
    let page = problems.order_by(Problem::id).paginate(50).await?.with_query_string();
    let problems = page
        .items()
        .iter()
        .map(|problem| {
            Ok(ProblemRow {
                line: ProblemLine::of(problem)?,
                duration: problem.duration_in_seconds() as f64,
                resolved_at: problem.resolved_at,
                is_notified: problem.notified_at.is_some(),
                acknowledger_name: problem.acknowledger.as_ref().map(|user| user.name.clone()),
                note: problem.note.clone(),
            })
        })
        .collect::<laravel::Result<Vec<_>>>()?;
    let servers: Vec<_> = Server::query()
        .filter(rights.servers())
        .order_by(Server::name)
        .get()
        .await?
        .into_iter()
        .map(|server| (server.id, server.name))
        .collect();

    Ok(view(
        "problems.index",
        data! {
            state,
            server_id => filters.server,
            servers,
            problems,
            page => page.current_page(),
            last_page => page.last_page(),
            previous_url => page.previous_page_url(),
            next_url => page.next_page_url(),
            timezone => laravel::config().section::<Panel>().timezone.clone(),
        },
    ))
}

/// Take charge of a problem, with a note for the others.
pub async fn update(
    mut problem: Problem,
    Authenticated(user): Authenticated<User>,
    Valid(input): Valid<Acknowledgement>,
) -> laravel::Result<Redirect> {
    let acknowledged_at = problem.acknowledged_at.unwrap_or_else(|| laravel::now().timestamp());
    update!(problem {
        acknowledged_at,
        acknowledged_by: user.id,
        note: input.note,
    })
    .await?;

    Ok(Redirect::back().with("status", format!("« {} » est pris en charge.", problem.title())))
}
