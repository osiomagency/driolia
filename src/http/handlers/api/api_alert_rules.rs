use laravel::prelude::*;
use serde::Serialize;

use super::{List, Targets};
use crate::models::{AlertOperator, AlertRule, Severity};
use crate::support::rights::Rights;

#[derive(Serialize)]
pub struct RuleItem {
    id: i64,
    name: String,
    metric: String,
    operator: AlertOperator,
    threshold: f64,
    for_minutes: i64,
    severity: Severity,
    #[serde(flatten)]
    targets: Targets,
    is_enabled: bool,
}

pub async fn index(rights: Rights) -> laravel::Result<Json<List<RuleItem>>> {
    let rules = AlertRule::query()
        .filter(rights.alert_rules())
        .order_by(AlertRule::name)
        .get()
        .await?;

    Ok(List::json(rules.into_iter().map(|rule| RuleItem {
        id: rule.id,
        name: rule.name,
        metric: rule.metric,
        operator: rule.operator,
        threshold: rule.threshold,
        for_minutes: rule.for_minutes,
        severity: rule.severity,
        targets: Targets::of(&rule.scope),
        is_enabled: rule.is_enabled,
    })))
}
