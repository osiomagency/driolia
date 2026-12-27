use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::validation::{Field, RuleError, ValidationRule, invalid};
use laravel::view::View;
use serde::Serialize;

use crate::models::{AlertOperator, AlertRule, Severity};
use crate::monitoring::metric_catalog::{ChoiceGroup, MetricCatalog};
use crate::support::rights::Rights;
use crate::support::scope::{self, KnownScope, Scope};
use crate::support::units::Unit;

struct KnownMetric;

impl ValidationRule for KnownMetric {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let name = field.value.and_then(|value| value.as_str()).unwrap_or_default();

        if MetricCatalog::load().await?.is_choice(name, true) {
            Ok(())
        } else {
            Err(field.reject("Choisis une métrique dans la liste."))
        }
    }
}

/// A number typed the French way or not: "62,5" or "62.5".
struct Decimal;

impl Decimal {
    fn parse(text: &str) -> Option<f64> {
        text.replace(',', ".")
            .parse()
            .ok()
            .filter(|number: &f64| number.is_finite())
    }
}

impl ValidationRule for Decimal {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        match field.value.and_then(|value| value.as_str()).and_then(Self::parse) {
            Some(_) => Ok(()),
            None => Err(field.reject("Le seuil doit être un nombre.")),
        }
    }
}

#[laravel::input(fills = AlertRule)]
#[validate(authenticated)]
pub struct AlertRuleForm {
    #[validate(
        required.message("Donne un nom à cette règle."),
        max_length(120).message("Le nom ne peut pas dépasser 120 caractères."),
    )]
    name: String,
    #[validate(required.message("Choisis une métrique dans la liste."), KnownMetric)]
    metric: String,
    #[validate(
        required.message("Choisis « au-dessus de » ou « en dessous de »."),
        invalid = "Choisis « au-dessus de » ou « en dessous de ».",
    )]
    operator: AlertOperator,
    #[fill(skip)]
    #[validate(required.message("Le seuil doit être un nombre."), Decimal)]
    threshold: String,
    #[validate(
        required.message("La durée doit être comprise entre 0 et 1440 minutes."),
        between(0, 1440).message("La durée doit être comprise entre 0 et 1440 minutes."),
        invalid = "La durée doit être comprise entre 0 et 1440 minutes.",
    )]
    for_minutes: i64,
    #[validate(required.message("Choisis une gravité."), invalid = "Choisis une gravité.")]
    severity: Severity,
    #[fill(skip)]
    #[validate(required.message("Choisis à quoi la règle s'applique."), KnownScope)]
    scope: String,
    #[serde(default)]
    is_enabled: bool,
}

impl AlertRuleForm {
    fn threshold(&self) -> f64 {
        Decimal::parse(&self.threshold).unwrap_or_default()
    }

    async fn scope(&self, rights: &Rights) -> laravel::Result<Scope> {
        let Some(scope) = Scope::parse(&self.scope) else {
            invalid!(scope => "Choisis à quoi la règle s'applique.");
        };

        if !rights.reaches(scope).await? {
            invalid!(scope => scope::out_of_reach(scope));
        }

        Ok(scope)
    }

    /// The metrics of the servers that the role does not see are not offered either.
    async fn check_metric(&self, rights: &Rights) -> laravel::Result<()> {
        if !MetricCatalog::of(rights).await?.is_choice(&self.metric, true) {
            invalid!(metric => "Choisis une métrique dans la liste.");
        }

        Ok(())
    }
}

#[laravel::query]
pub struct NewRule {
    server: Option<i64>,
}

#[derive(Serialize)]
struct RuleGroup {
    name: String,
    rules: Vec<RuleRow>,
}

#[derive(Serialize)]
struct RuleRow {
    id: i64,
    name: String,
    severity: Severity,
    condition: String,
    /// None when it applies everywhere.
    scope_name: Option<String>,
    is_enabled: bool,
}

#[derive(Serialize)]
struct RuleFields {
    id: Option<i64>,
    name: Option<String>,
    metric: String,
    operator: AlertOperator,
    threshold: Option<String>,
    for_minutes: i64,
    severity: Severity,
    scope: String,
    is_enabled: bool,
}

pub async fn index(rights: Rights) -> laravel::Result<View> {
    let catalog = MetricCatalog::of(&rights).await?;
    let rules = AlertRule::query()
        .with((AlertRule::server, AlertRule::server_group))
        .filter(rights.alert_rules())
        .order_by(AlertRule::id)
        .get()
        .await?;
    let mut groups: Vec<RuleGroup> = Vec::new();

    for rule in rules {
        let metric = catalog.describe(&rule.metric);
        let mut condition = match (metric.unit, rule.operator) {
            (Unit::State, AlertOperator::Below) => format!("{} : non", metric.label),
            (Unit::State, AlertOperator::Above) => format!("{} : oui", metric.label),
            (unit, operator) => format!("{} {} {}", metric.label, operator.label(), unit.format(rule.threshold)),
        };

        if rule.for_minutes > 0 {
            condition += &format!(" pendant {} min", rule.for_minutes);
        }

        let row = RuleRow {
            id: rule.id,
            severity: rule.severity,
            condition,
            scope_name: match rule.scope() {
                Scope::Everything => None,
                Scope::Group(_) => rule.server_group.as_ref().map(|group| format!("Groupe {}", group.name)),
                Scope::Server(_) => rule.server.as_ref().map(|server| server.name.clone()),
            },
            is_enabled: rule.is_enabled,
            name: rule.name,
        };

        match groups.iter_mut().find(|group| group.name == metric.group) {
            Some(group) => group.rules.push(row),
            None => groups.push(RuleGroup {
                name: metric.group,
                rules: vec![row],
            }),
        }
    }

    Ok(view("alerts.rules", data! { groups }))
}

pub async fn create(rights: Rights, Query(query): Query<NewRule>) -> laravel::Result<View> {
    let fields = RuleFields {
        id: None,
        name: None,
        metric: "cpu.usage".into(),
        operator: AlertOperator::Above,
        threshold: None,
        for_minutes: 5,
        severity: Severity::Warning,
        scope: Scope::new(query.server, None).value(),
        is_enabled: true,
    };

    form(fields, &rights).await
}

pub async fn store(rights: Rights, Valid(input): Valid<AlertRuleForm>) -> laravel::Result<Redirect> {
    let threshold = input.threshold();
    let scope = input.scope(&rights).await?;
    input.check_metric(&rights).await?;
    let rule = create!(AlertRule {
        threshold,
        server_id: scope.server_id(),
        server_group_id: scope.server_group_id(),
        ..input
    })
    .await?;

    Ok(redirect!(index).with("status", format!("Règle « {} » ajoutée.", rule.name)))
}

pub async fn edit(rule: AlertRule, rights: Rights) -> laravel::Result<View> {
    let fields = RuleFields {
        id: Some(rule.id),
        scope: rule.scope().value(),
        name: Some(rule.name),
        metric: rule.metric,
        operator: rule.operator,
        threshold: Some(rule.threshold.to_string()),
        for_minutes: rule.for_minutes,
        severity: rule.severity,
        is_enabled: rule.is_enabled,
    };

    form(fields, &rights).await
}

pub async fn update(
    mut rule: AlertRule,
    rights: Rights,
    Valid(input): Valid<AlertRuleForm>,
) -> laravel::Result<Redirect> {
    let threshold = input.threshold();
    let scope = input.scope(&rights).await?;
    input.check_metric(&rights).await?;
    update!(rule {
        threshold,
        server_id: scope.server_id(),
        server_group_id: scope.server_group_id(),
        ..input
    })
    .await?;

    if !rule.is_enabled {
        rule.close_problems().await?;
    }

    Ok(redirect!(index).with("status", format!("Règle « {} » enregistrée.", rule.name)))
}

pub async fn destroy(rule: AlertRule) -> laravel::Result<Redirect> {
    let status = format!("Règle « {} » supprimée.", rule.name);
    rule.close_problems().await?;
    rule.delete().await?;

    Ok(redirect!(index).with("status", status))
}

async fn form(rule: RuleFields, rights: &Rights) -> laravel::Result<View> {
    let catalog = MetricCatalog::of(rights).await?;
    let metrics: Vec<_> = catalog
        .choices(true)
        .into_iter()
        .map(|group| ChoiceGroup {
            label: group.label,
            options: group
                .options
                .into_iter()
                .map(|(name, label)| {
                    let label = format!("{label} ({})", catalog.describe(&name).unit.symbol());

                    (name, label)
                })
                .collect(),
        })
        .collect();
    let scopes = scope::choices(rights).await?;
    let operators = AlertOperator::ALL.map(|operator| (operator, operator.label()));
    let severities = Severity::ALL.map(|severity| (severity, severity.label()));

    Ok(view(
        "alerts.rule-form",
        data! { rule, metrics, scopes, operators, severities },
    ))
}
