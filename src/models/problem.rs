use laravel::db::Condition;
use laravel::model::{BelongsTo, Faker, IntoCreate, create, factory, model};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::{AlertOperator, AlertRule, Monitor, Server, Severity, User};
use crate::monitoring::metric_catalog;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum ProblemState {
    /// The threshold is crossed, but not for long enough to raise an alert yet.
    Pending,
    Open,
    Resolved,
}

/// An alert rule that a server or a monitor is breaking, or broke in the past.
/// It keeps its own copy of the rule so the history survives later changes.
#[model]
pub struct Problem {
    pub id: i64,
    pub server_id: Option<i64>,
    pub monitor_id: Option<i64>,
    pub alert_rule_id: Option<i64>,
    pub name: String,
    pub metric_key: String,
    pub severity: Severity,
    pub state: ProblemState,
    pub operator: AlertOperator,
    pub threshold: f64,
    pub value: f64,
    pub detail: Option<String>,
    pub breached_since: Timestamp,
    pub cleared_since: Option<Timestamp>,
    pub opened_at: Option<Timestamp>,
    pub resolved_at: Option<Timestamp>,
    pub notified_at: Option<Timestamp>,
    pub acknowledged_at: Option<Timestamp>,
    pub acknowledged_by: Option<i64>,
    pub note: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub server: BelongsTo<Option<Server>>,
    #[belongs_to]
    pub monitor: BelongsTo<Option<Monitor>>,
    #[belongs_to]
    pub alert_rule: BelongsTo<Option<AlertRule>>,
    #[belongs_to(foreign_key = "acknowledged_by")]
    pub acknowledger: BelongsTo<Option<User>>,
}

impl Problem {
    pub fn is_open() -> Condition {
        Problem::state.eq(ProblemState::Open)
    }

    /// What is wrong, for example "Disque presque plein (/data)".
    pub fn title(&self) -> String {
        match metric_catalog::split(&self.metric_key) {
            (name, Some(instance)) if name != metric_catalog::CUSTOM => format!("{} ({instance})", self.name),
            _ => self.name.clone(),
        }
    }

    /// How long it lasted, or has lasted so far, in seconds.
    pub fn duration_in_seconds(&self) -> i64 {
        let end = self.resolved_at.unwrap_or_else(|| laravel::now().timestamp());

        end.as_second() - self.breached_since.as_second()
    }
}

#[factory(Problem)]
pub struct ProblemFactory;

impl ProblemFactory {
    /// Open for five minutes. Pass `server: &server` or `monitor: &monitor`.
    fn definition(_fake: &mut Faker) -> impl IntoCreate<Problem> {
        let since = laravel::now().timestamp() - 5.minutes();

        create!(Problem {
            name: "Processeur chargé",
            metric_key: "cpu.usage",
            severity: Severity::Warning,
            state: ProblemState::Open,
            operator: AlertOperator::Above,
            threshold: 50.0,
            value: 80.0,
            detail: "Processeur utilisé : 80 % (seuil : 50 %).",
            breached_since: since,
            opened_at: since,
        })
    }

    /// A problem that is over.
    pub fn resolved(self) -> Self {
        self.state(|problem, _| problem.state(ProblemState::Resolved).resolved_at(laravel::now()))
    }
}
