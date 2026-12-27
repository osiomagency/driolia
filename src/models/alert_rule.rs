use laravel::model::{BelongsTo, Faker, IntoCreate, create, factory, model, update};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::{Problem, ProblemState, Server, ServerGroup};
use crate::support::scope::Scope;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum AlertOperator {
    Above,
    Below,
}

impl AlertOperator {
    pub const ALL: [Self; 2] = [Self::Above, Self::Below];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Above => "above",
            Self::Below => "below",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Above => "au-dessus de",
            Self::Below => "en dessous de",
        }
    }

    pub fn matches(self, value: f64, threshold: f64) -> bool {
        match self {
            Self::Above => value > threshold,
            Self::Below => value < threshold,
        }
    }
}

/// The variants are in order: the most serious is the greatest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub const ALL: [Self; 3] = [Self::Info, Self::Warning, Self::Critical];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "Information",
            Self::Warning => "Avertissement",
            Self::Critical => "Critique",
        }
    }
}

/// The threshold a metric must not cross, on every server, on those of a group or on a single one.
#[model]
pub struct AlertRule {
    pub id: i64,
    pub server_id: Option<i64>,
    pub server_group_id: Option<i64>,
    pub name: String,
    pub metric: String,
    pub operator: AlertOperator,
    pub threshold: f64,
    #[default]
    pub for_minutes: i64,
    pub severity: Severity,
    #[default]
    pub is_enabled: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub server: BelongsTo<Option<Server>>,
    #[belongs_to]
    pub server_group: BelongsTo<Option<ServerGroup>>,
}

impl AlertRule {
    pub fn scope(&self) -> Scope {
        Scope::new(self.server_id, self.server_group_id)
    }

    pub fn is_breached_by(&self, value: f64) -> bool {
        self.operator.matches(value, self.threshold)
    }

    /// What two rules have in common when one is the exception to the other.
    pub fn signature(&self) -> (String, AlertOperator, Severity) {
        (self.metric.clone(), self.operator, self.severity)
    }

    /// A rule that is gone or off can no longer resolve what it raised.
    pub async fn close_problems(&self) -> laravel::Result<()> {
        let raised = |state| Problem::alert_rule_id.eq(self.id) & Problem::state.eq(state);

        Problem::query().filter(raised(ProblemState::Pending)).delete().await?;
        update!(Problem::query().filter(raised(ProblemState::Open)) {
            state: ProblemState::Resolved,
            resolved_at: laravel::now(),
        })
        .await?;

        Ok(())
    }
}

#[factory(AlertRule)]
pub struct AlertRuleFactory;

impl AlertRuleFactory {
    /// A busy processor raises a warning at once.
    fn definition(_fake: &mut Faker) -> impl IntoCreate<AlertRule> {
        create!(AlertRule {
            name: "Processeur chargé",
            metric: "cpu.usage",
            operator: AlertOperator::Above,
            threshold: 50.0,
            for_minutes: 0,
            severity: Severity::Warning,
        })
    }
}
