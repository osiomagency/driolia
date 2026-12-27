//! What the security checks found: on one server, then on all of them.

use std::cmp::Reverse;
use std::collections::HashMap;

use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::view::View;
use serde::Serialize;

use crate::models::{SecurityCheck, SecurityException, Server, ServerGroup, Severity};
use crate::services::security_audit::verdict::{self, Verdict};
use crate::services::security_audit::{self, Outcome};
use crate::support::rights::Rights;
use crate::support::scope::{self, Scope};

/// Checks come every day: beyond that, something keeps them from running.
const FRESH_DAYS: i64 = 3;

/// A point that somebody accepted, whether the last check still found it or not.
#[derive(Serialize)]
struct AcceptedPoint {
    id: i64,
    title: String,
    details: Vec<String>,
    severity: Severity,
    reason: String,
    author: Option<String>,
    accepted_at: Timestamp,
    is_found: bool,
}

/// What each kind of point takes away, for the line that explains the mark.
#[derive(Serialize)]
struct Costs {
    critical: i64,
    warning: i64,
    info: i64,
    unverified: i64,
}

impl Costs {
    fn current() -> Self {
        Self {
            critical: verdict::cost(Severity::Critical),
            warning: verdict::cost(Severity::Warning),
            info: verdict::cost(Severity::Info),
            unverified: verdict::UNVERIFIED_COST,
        }
    }
}

/// The last check of a server, for its tab.
pub async fn panel(server: &Server, notice: Option<String>, failure: Option<String>) -> laravel::Result<View> {
    let check = SecurityCheck::first_where(SecurityCheck::server_id.eq(server.id)).await?;
    let exceptions = SecurityException::query()
        .with(SecurityException::user)
        .filter(SecurityException::server_id.eq(server.id))
        .order_by(SecurityException::id)
        .get()
        .await?;
    let verdict = check
        .as_ref()
        .and_then(|check| security_audit::verdict(server, check, &exceptions));
    let accepted: Vec<_> = verdict
        .iter()
        .flat_map(|verdict| {
            exceptions
                .iter()
                .filter_map(|exception| accepted_point(exception, verdict))
        })
        .collect();
    // Said again among what is to fix, since it is not what was accepted.
    let changed: Vec<_> = verdict
        .iter()
        .flat_map(|verdict| &verdict.findings)
        .filter(|finding| exceptions.iter().any(|exception| exception.point == finding.point))
        .map(|finding| finding.point.clone())
        .collect();
    let is_running = check.as_ref().is_some_and(SecurityCheck::is_running);
    let checked_at = check.as_ref().and_then(|check| check.checked_at);
    let failure = failure.or_else(|| {
        check
            .as_ref()
            .filter(|_| !is_running)
            .and_then(|check| check.last_error.clone())
            .map(|reason| format!("Le dernier contrôle a échoué. {reason}"))
    });

    Ok(view(
        "servers.partials.security",
        data! {
            server_id => server.id,
            level => verdict.as_ref().map(|verdict| verdict.mark.level()),
            verdict,
            accepted,
            changed,
            costs => Costs::current(),
            needs_root => check.and_then(|check| check.facts).is_some_and(|facts| !facts.as_root),
            // Sent back with an exception, to know what was on the screen.
            check_time => checked_at.map(Timestamp::as_second),
            checked_at,
            is_outdated => checked_at.is_some_and(is_outdated),
            is_running,
            notice,
            failure,
        },
    ))
}

/// The same after a check, with what came out of it.
pub async fn panel_after(server: &Server, outcome: Outcome) -> laravel::Result<View> {
    let notice =
        (outcome == Outcome::AlreadyRunning).then(|| "Un contrôle est déjà en cours sur ce serveur.".to_owned());

    panel(server, notice, None).await
}

fn accepted_point(exception: &SecurityException, verdict: &Verdict) -> Option<AcceptedPoint> {
    let found = verdict.accepted.iter().find(|finding| finding.point == exception.point);

    if found.is_none() && verdict.findings.iter().any(|finding| finding.point == exception.point) {
        return None;
    }

    Some(AcceptedPoint {
        id: exception.id,
        title: found.map_or_else(|| exception.title.clone(), |finding| finding.title.clone()),
        details: found.map(|finding| finding.details.clone()).unwrap_or_default(),
        severity: found.map_or(exception.severity, |finding| finding.severity),
        reason: exception.reason.clone(),
        author: exception.user.as_ref().map(|user| user.name.clone()),
        accepted_at: exception.updated_at,
        is_found: found.is_some(),
    })
}

fn is_outdated(checked_at: Timestamp) -> bool {
    checked_at < laravel::now().timestamp() - (FRESH_DAYS * 24).hours()
}

/// A server on the page of all of them.
#[derive(Serialize)]
struct FleetRow {
    id: i64,
    name: String,
    group: Option<String>,
    letter: Option<char>,
    score: Option<i64>,
    level: Option<&'static str>,
    critical: usize,
    warning: usize,
    info: usize,
    unverified: usize,
    worst: Option<(Severity, String)>,
    checked_at: Option<Timestamp>,
    is_outdated: bool,
    is_running: bool,
    last_error: Option<String>,
    /// Why a check is not possible, none when it is.
    obstacle: Option<&'static str>,
}

/// What the whole list comes down to.
#[derive(Default, Serialize)]
struct FleetSummary {
    critical: usize,
    critical_servers: usize,
    warning: usize,
    never_checked: usize,
    outdated: usize,
    checked: usize,
}

pub async fn fleet(rights: &Rights, scope: &Scope) -> laravel::Result<View> {
    let servers = servers(rights, scope).await?;
    let ids: Vec<_> = servers.iter().map(|server| server.id).collect();
    let checks: HashMap<i64, SecurityCheck> = SecurityCheck::query()
        .filter(SecurityCheck::server_id.is_in(ids.iter().copied()))
        .get()
        .await?
        .into_iter()
        .map(|check| (check.server_id, check))
        .collect();
    let mut exceptions: HashMap<i64, Vec<SecurityException>> = HashMap::new();

    for exception in SecurityException::query()
        .filter(SecurityException::server_id.is_in(ids))
        .get()
        .await?
    {
        exceptions.entry(exception.server_id).or_default().push(exception);
    }

    let groups: HashMap<i64, String> = ServerGroup::query()
        .filter(rights.server_groups())
        .get()
        .await?
        .into_iter()
        .map(|group| (group.id, group.name))
        .collect();
    let mut rows: Vec<_> = servers
        .iter()
        .map(|server| {
            FleetRow::of(
                server,
                server.server_group_id.and_then(|id| groups.get(&id).cloned()),
                checks.get(&server.id),
                exceptions.get(&server.id).map(Vec::as_slice).unwrap_or_default(),
            )
        })
        .collect();

    // The worst first, then those nobody can tell anything about.
    rows.sort_by_key(|row| {
        (
            row.obstacle.is_some(),
            row.score.is_none(),
            row.score,
            Reverse(row.critical),
        )
    });

    Ok(view(
        "security.index",
        data! {
            title => "Sécurité des serveurs",
            summary => FleetSummary::of(&rows),
            is_running => rows.iter().any(|row| row.is_running),
            can_check => rows.iter().any(|row| row.obstacle.is_none()),
            scope => (!scope.is_everything()).then(|| scope.value()),
            scopes => scope::choices(rights).await?,
            servers => rows,
        },
    ))
}

/// Those of the page, in the order of their names.
pub async fn servers(rights: &Rights, scope: &Scope) -> laravel::Result<Vec<Server>> {
    let mut servers = Server::query()
        .filter(rights.servers())
        .order_by(Server::name)
        .order_by(Server::id)
        .get()
        .await?;
    servers.retain(|server| scope.covers(Some(server.id), server.server_group_id));

    Ok(servers)
}

impl FleetRow {
    fn of(
        server: &Server,
        group: Option<String>,
        check: Option<&SecurityCheck>,
        exceptions: &[SecurityException],
    ) -> Self {
        let obstacle = if server.is_pending() || server.last_seen_at.is_none() {
            Some("Pas encore connecté")
        } else if !server.connection.accepts_commands() {
            Some("Son agent n'envoie que ses métriques")
        } else {
            None
        };
        // An agent that no longer takes commands would leave its last result there for ever.
        let check = check.filter(|_| obstacle.is_none());
        let verdict = check.and_then(|check| security_audit::verdict(server, check, exceptions));
        let count = |severity| verdict.as_ref().map_or(0, |verdict| verdict.count(severity));
        let checked_at = check.and_then(|check| check.checked_at);

        Self {
            id: server.id,
            name: server.name.clone(),
            group,
            letter: verdict.as_ref().map(|verdict| verdict.mark.letter),
            score: verdict.as_ref().map(|verdict| verdict.mark.score),
            level: verdict.as_ref().map(|verdict| verdict.mark.level()),
            critical: count(Severity::Critical),
            warning: count(Severity::Warning),
            info: count(Severity::Info),
            unverified: verdict.as_ref().map_or(0, |verdict| verdict.unverified.len()),
            worst: verdict
                .as_ref()
                .and_then(|verdict| verdict.findings.first())
                .map(|finding| (finding.severity, finding.title.clone())),
            checked_at,
            is_outdated: checked_at.is_some_and(is_outdated),
            is_running: check.is_some_and(SecurityCheck::is_running),
            last_error: check.and_then(|check| check.last_error.clone()),
            obstacle,
        }
    }
}

impl FleetSummary {
    fn of(rows: &[FleetRow]) -> Self {
        let mut summary = Self::default();

        for row in rows.iter().filter(|row| row.obstacle.is_none()) {
            summary.critical += row.critical;
            summary.critical_servers += usize::from(row.critical > 0);
            summary.warning += row.warning;
            summary.checked += usize::from(row.checked_at.is_some());
            summary.never_checked += usize::from(row.checked_at.is_none());
            summary.outdated += usize::from(row.is_outdated);
        }

        summary
    }
}
