use laravel::auth::Authenticated;
use laravel::db;
use laravel::model::update;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::view::View;
use serde::Serialize;

use crate::config::panel::Panel;
use crate::models::{Problem, ProblemState, Severity, User};
use crate::support::problem_line::ProblemLine;
use crate::support::rights::Rights;
use crate::support::scope::{self, Scope};

#[laravel::query]
pub struct Filters {
    state: Option<ProblemState>,
    /// `Scope::value()`, or the id of a single server.
    server: Option<String>,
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
    let scope = filters
        .server
        .as_deref()
        .and_then(|text| text.parse().ok().map(Scope::server).or_else(|| Scope::parse(text)))
        .filter(|scope| !scope.is_everything());
    let shown: Option<Vec<i64>> = match &scope {
        Some(scope) => {
            let servers: Vec<(i64, Option<i64>)> = db::table("servers")
                .select(["id", "server_group_id"])
                .filter(rights.servers())
                .get()
                .await?;

            Some(
                servers
                    .into_iter()
                    .filter(|(id, group_id)| scope.covers(Some(*id), *group_id))
                    .map(|(id, _)| id)
                    .collect(),
            )
        }
        None => None,
    };
    let problems = Problem::query()
        .with((Problem::server, Problem::monitor, Problem::acknowledger))
        .filter(rights.problems())
        .filter(Problem::state.eq(state))
        .filter(match &shown {
            Some(ids) => Problem::server_id.is_in(ids.iter().copied()),
            None => rights.problems(),
        });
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

    Ok(view(
        "problems.index",
        data! {
            state,
            scope => scope.map(|scope| scope.value()),
            scopes => scope::choices(&rights).await?,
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
