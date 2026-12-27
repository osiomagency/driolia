//! Compares fresh readings with the alert rules, opens and resolves problems accordingly.

use std::collections::{HashMap, HashSet};

use laravel::model::{create, update};

use crate::models::{AlertRule, Problem, ProblemState, Readings, Source};
use crate::monitoring::metric_catalog::{self, MetricCatalog};
use crate::monitoring::problem_notifier;
use crate::support::format;

/// How long a value must be back to normal before its problem is resolved,
/// so a value that hovers around the threshold does not alert again and again.
const RECOVERY_SECONDS: i64 = 120;

/// The `last_error` and the facts of the source must already be those of these readings.
pub async fn evaluate(source: Source<'_>, readings: &Readings) -> laravel::Result<()> {
    let rules = rules_for(source).await?;
    let catalog = MetricCatalog::load().await?;
    let is_down = readings.get("up").is_some_and(|up| *up < 1.0);

    let mut problems: HashMap<(Option<i64>, String), Problem> = Problem::query()
        .filter(source.has_problem())
        .filter(Problem::state.is_in([ProblemState::Pending, ProblemState::Open]))
        .get()
        .await?
        .into_iter()
        .map(|problem| ((problem.alert_rule_id, problem.metric_key.clone()), problem))
        .collect();
    let mut already_raised = HashSet::new();

    for rule in &rules {
        for (key, value) in readings {
            if !metric_catalog::covers(&rule.metric, key) {
                continue;
            }

            let problem = problems.remove(&(Some(rule.id), key.clone()));
            let topic = (rule.operator.as_str(), key.as_str());

            // A full disk is also an almost full one: only the most serious rule speaks.
            if already_raised.contains(&topic) {
                dismiss(problem).await?;

                continue;
            }

            let is_open = if rule.is_breached_by(*value) {
                let detail = explain(&catalog, source, rule, key, *value, readings);

                raise(source, rule, problem, key, *value, detail).await?
            } else {
                recover(problem, Some(*value)).await?
            };

            if is_open {
                already_raised.insert(topic);
            }
        }
    }

    for problem in problems.into_values() {
        if !rules.iter().any(|rule| Some(rule.id) == problem.alert_rule_id) {
            dismiss(Some(problem)).await?;
        } else if !is_down {
            recover(Some(problem), None).await?;
        }
    }

    notify(source).await
}

/// The rules that apply, most serious first. Of those about the same metric with the same severity,
/// only the narrowest speaks: the one of the server, else the one of its group, else the general one.
async fn rules_for(source: Source<'_>) -> laravel::Result<Vec<AlertRule>> {
    let (server_id, server_group_id) = match source {
        Source::Server(server) => (Some(server.id), server.server_group_id),
        Source::Monitor(monitor) => (monitor.server_id, monitor.server_group_id().await?),
    };
    let watches_probes = matches!(source, Source::Monitor(_));

    let mut rules = AlertRule::query().order_by(AlertRule::id).get().await?;
    rules.retain(|rule| {
        rule.metric.starts_with("probe.") == watches_probes && rule.scope.covers(server_id, server_group_id)
    });

    let precision = |rule: &AlertRule| rule.scope.precision(server_id, server_group_id);
    let precisions: Vec<_> = rules.iter().map(|rule| (rule.signature(), precision(rule))).collect();

    rules.retain(|rule| {
        let is_replaced = precisions
            .iter()
            .any(|(signature, narrowest)| *signature == rule.signature() && *narrowest > precision(rule));

        rule.is_enabled && !is_replaced
    });
    rules.sort_by_key(|rule| std::cmp::Reverse(rule.severity));

    Ok(rules)
}

/// Returns whether the problem is open, as opposed to waiting for its delay to pass.
async fn raise(
    source: Source<'_>,
    rule: &AlertRule,
    problem: Option<Problem>,
    key: &str,
    value: f64,
    detail: String,
) -> laravel::Result<bool> {
    let now = laravel::now().timestamp();
    let was_open = problem
        .as_ref()
        .is_some_and(|problem| problem.state == ProblemState::Open);
    let breached_since = problem.as_ref().map_or(now, |problem| problem.breached_since);
    let is_open = was_open || now.as_second() - breached_since.as_second() >= rule.for_minutes * 60;
    let state = if is_open {
        ProblemState::Open
    } else {
        ProblemState::Pending
    };

    let Some(mut problem) = problem else {
        create!(Problem {
            server_id: source.server_id(),
            monitor_id: source.monitor_id(),
            alert_rule_id: rule.id,
            name: &rule.name,
            metric_key: key,
            severity: rule.severity,
            state,
            operator: rule.operator,
            threshold: rule.threshold,
            value,
            detail,
            breached_since,
            opened_at: is_open.then_some(now),
        })
        .await?;

        return Ok(is_open);
    };

    let opened_at = if was_open {
        problem.opened_at
    } else {
        is_open.then_some(now)
    };

    update!(problem {
        name: &rule.name,
        severity: rule.severity,
        state,
        operator: rule.operator,
        threshold: rule.threshold,
        value,
        detail,
        cleared_since: None,
        opened_at,
    })
    .await?;

    Ok(is_open)
}

/// Returns whether the problem is still open.
async fn recover(problem: Option<Problem>, value: Option<f64>) -> laravel::Result<bool> {
    let Some(mut problem) = problem else {
        return Ok(false);
    };

    if problem.state != ProblemState::Open {
        problem.delete().await?;

        return Ok(false);
    }

    let now = laravel::now().timestamp();
    let cleared_since = problem.cleared_since.unwrap_or(now);
    let value = value.unwrap_or(problem.value);

    if now.as_second() - cleared_since.as_second() < RECOVERY_SECONDS {
        update!(problem { cleared_since, value }).await?;

        return Ok(true);
    }

    update!(problem {
        cleared_since,
        value,
        state: ProblemState::Resolved,
        resolved_at: now,
    })
    .await?;

    if problem.notified_at.is_some() {
        problem_notifier::resolved(&problem).await?;
    }

    Ok(false)
}

/// Close a problem nobody needs to hear about: its rule changed, or a more serious one took over.
async fn dismiss(problem: Option<Problem>) -> laravel::Result<()> {
    let Some(mut problem) = problem else {
        return Ok(());
    };

    if problem.state != ProblemState::Open {
        return problem.delete().await;
    }

    update!(problem {
        state: ProblemState::Resolved,
        resolved_at: laravel::now()
    })
    .await?;

    Ok(())
}

/// Send what has not been sent yet, including problems that opened during a maintenance.
async fn notify(source: Source<'_>) -> laravel::Result<()> {
    let is_in_maintenance = match source {
        Source::Server(server) => server.is_in_maintenance(),
        Source::Monitor(monitor) => monitor.is_in_maintenance().await?,
    };

    if is_in_maintenance {
        return Ok(());
    }

    let unannounced = Problem::query()
        .filter(source.has_problem() & Problem::is_open())
        .filter(Problem::notified_at.is_null() & Problem::cleared_since.is_null())
        .order_by(Problem::id)
        .get()
        .await?;

    for mut problem in unannounced {
        if problem_notifier::opened(&problem).await? {
            update!(problem {
                notified_at: laravel::now()
            })
            .await?;
        }
    }

    Ok(())
}

fn explain(
    catalog: &MetricCatalog,
    source: Source<'_>,
    rule: &AlertRule,
    key: &str,
    value: f64,
    readings: &Readings,
) -> String {
    let metric = catalog.describe(key);
    let formatted = metric.unit.format(value);

    match metric.name.as_str() {
        "up" | "probe.up" => last_error(source).unwrap_or("Aucune réponse.").to_owned(),
        "system.reboot_required" => "Un redémarrage est nécessaire pour terminer des mises à jour.".to_owned(),
        "services.failed" => match failed_units(source) {
            [] => format!("{formatted} services en échec."),
            units => units.join(", "),
        },
        "disk.used_percent" => {
            let free_key = format!("disk.free[{}]", metric.instance.as_deref().unwrap_or_default());
            let free = readings.get(&free_key).copied().unwrap_or(0.0);

            format!("Rempli à {formatted}, il reste {}.", format::bytes(free))
        }
        _ => format!(
            "{} : {formatted} (seuil : {}).",
            metric.label,
            metric.unit.format(rule.threshold)
        ),
    }
}

fn last_error(source: Source<'_>) -> Option<&str> {
    match source {
        Source::Server(server) => server.last_error.as_deref(),
        Source::Monitor(monitor) => monitor.last_error.as_deref(),
    }
}

fn failed_units(source: Source<'_>) -> &[String] {
    match source {
        Source::Server(server) => server.info.as_ref().map_or(&[], |info| &info.failed_units),
        Source::Monitor(_) => &[],
    }
}
