use laravel::prelude::*;
use serde::Serialize;

use super::List;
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
    /// None with no group either: every server.
    server_id: Option<i64>,
    server_group_id: Option<i64>,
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
        server_id: rule.server_id,
        server_group_id: rule.server_group_id,
        is_enabled: rule.is_enabled,
    })))
}
