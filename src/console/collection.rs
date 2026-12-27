use std::future::Future;

use laravel::console::{Console, command};
use laravel::prelude::*;
use laravel::schedule::{self, Schedule};
use laravel::stream::{self, StreamExt};
use laravel::task;

use crate::models::{CommandLog, MetricSample, Monitor, Problem, ProblemState, Resolution, Server};
use crate::monitoring::{inventory_collector, monitor_checker};
use crate::services::agent::{jobs, update};
use crate::services::security_audit::{self, Outcome};
use crate::services::{scheduled_runner, server_monitor, update_refresher};
use crate::support::collector;

/// How many servers, or monitors, are checked at the same time.
const CONCURRENCY: usize = 8;

#[schedule::tasks]
fn schedule(schedule: &mut Schedule) {
    schedule
        .command("servers:check")
        .every_minute()
        .without_overlapping_for(10.minutes());
    schedule
        .command("monitors:check")
        .every_minute()
        .without_overlapping_for(10.minutes());
    // Without a lock: each command is claimed, and a long one must not hold back the next.
    schedule.command("commands:run").every_minute();
    // Each server once a day: those whose turn has come, a few at a time.
    schedule
        .command("security:check")
        .every_ten_minutes()
        .without_overlapping_for(30.minutes());
    // Apart from the checks: a slow mirror must not hold back the metrics.
    schedule
        .command("updates:refresh")
        .every_five_minutes()
        .without_overlapping_for(30.minutes());
    schedule
        .command("agents:update")
        .every_five_minutes()
        .without_overlapping_for(5.minutes());
    schedule.command("metrics:prune").hourly();
    schedule.command("access:prune").hourly();
    // Most passes have nothing to do. Not on the hour, when everybody calls GitHub.
    schedule.command("panel:updates").hourly_at(17);
    schedule.command("auth:prune-tokens").daily();
}

/// Connect to every server, record its metrics and raise alerts.
#[command("servers:check")]
pub async fn check_servers(
    /// Only check these servers, by id.
    servers: Vec<i64>,
    console: &mut Console,
) -> laravel::Result<()> {
    if servers.is_empty() {
        collector::mark_as_running().await?;
    }

    let mut connected = Server::query().filter(Server::last_seen_at.is_not_null());

    if !servers.is_empty() {
        connected = connected.filter(Server::id.is_in(servers));
    }

    let checks = connected
        .order_by(Server::id)
        .get()
        .await?
        .into_iter()
        .map(|server| (server.name.clone(), check_server(server)));

    run(checks, console).await;

    Ok(())
}

/// Call every monitored site and port, record how it answers and raise alerts.
#[command("monitors:check")]
pub async fn check_monitors(
    /// Only check these monitors, by id.
    monitors: Vec<i64>,
    console: &mut Console,
) -> laravel::Result<()> {
    let mut enabled = Monitor::query().filter(Monitor::is_enabled.eq(true));

    if !monitors.is_empty() {
        enabled = enabled.filter(Monitor::id.is_in(monitors));
    }

    let checks = enabled
        .order_by(Monitor::id)
        .get()
        .await?
        .into_iter()
        .map(|monitor| (monitor.name.clone(), check_monitor(monitor)));

    run(checks, console).await;

    Ok(())
}

/// Look for the weak points of the servers that were not checked for a day.
#[command("security:check")]
pub async fn check_security(
    /// Only check these servers, by id, whenever their last check was.
    servers: Vec<i64>,
    console: &mut Console,
) -> laravel::Result<()> {
    let targets = if servers.is_empty() {
        security_audit::due().await?
    } else {
        let mut targets = Server::query()
            .filter(Server::id.is_in(servers))
            .order_by(Server::id)
            .get()
            .await?;
        targets.retain(security_audit::is_possible);

        targets
    };
    let checks = targets.into_iter().map(|server| {
        (server.name.clone(), async move {
            Ok(match security_audit::run(&server).await? {
                Outcome::Done => "contrôlé".to_owned(),
                Outcome::AlreadyRunning => "contrôle déjà en cours".to_owned(),
                Outcome::Failed(reason) => format!("contrôle impossible, {reason}"),
            })
        })
    });

    run(checks, console).await;

    Ok(())
}

/// Have the servers that asked for it look for new updates, once a day, without installing any.
#[command("updates:refresh")]
pub async fn refresh_updates(console: &mut Console) -> laravel::Result<()> {
    let refreshes = update_refresher::due().await?.into_iter().map(|mut server| {
        (server.name.clone(), async move {
            Ok(match update_refresher::refresh(&mut server).await? {
                None => "liste actualisée".to_owned(),
                Some(reason) => format!("actualisation impossible, {reason}"),
            })
        })
    });

    run(refreshes, console).await;

    Ok(())
}

/// Offer the agents the version that comes with this panel, a few at a time.
#[command("agents:update")]
pub async fn update_agents(console: &mut Console) -> laravel::Result<()> {
    let count = update::request_due().await?;
    console.success(format!("Mise à jour demandée à {count} agent(s)."));

    Ok(())
}

/// Run the scheduled commands that are due.
#[command("commands:run")]
pub async fn run_scheduled_commands(console: &mut Console) -> laravel::Result<()> {
    let mut runs = Vec::new();

    for command in scheduled_runner::claim_due().await? {
        let servers = command.targets().await?;
        console.line(format!("{} : {} serveur(s)", command.name, servers.len()));
        runs.push(task::spawn(scheduled_runner::run(command, servers)));
    }

    for run in runs {
        if let Err(error) = run.await.map_err(laravel::Error::from).flatten() {
            laravel::report(error);
        }
    }

    Ok(())
}

/// Delete the samples, the resolved problems and the output of the scheduled commands that have been
/// kept long enough.
#[command("metrics:prune")]
pub async fn prune(console: &mut Console) -> laravel::Result<()> {
    let mut samples = 0;

    for resolution in Resolution::ALL {
        samples += MetricSample::query()
            .filter(MetricSample::is_expired(resolution))
            .delete()
            .await?;
    }

    let problems = Problem::query()
        .filter(Problem::state.eq(ProblemState::Resolved))
        .filter(Problem::resolved_at.lt((laravel::now() - 1.year()).timestamp()))
        .delete()
        .await?;

    let commands = CommandLog::query()
        .filter(CommandLog::scheduled_command_id.is_not_null())
        .filter(CommandLog::created_at.lt((laravel::now() - 3.months()).timestamp()))
        .delete()
        .await?;

    jobs::prune().await?;

    console.success(format!(
        "{samples} relevés, {problems} problèmes et {commands} commandes programmées supprimés."
    ));

    Ok(())
}

async fn check_server(mut server: Server) -> laravel::Result<String> {
    let answered = server_monitor::check(&mut server).await?;
    let mut outcome = describe(answered || server.is_online(), server.last_error.as_deref());

    if answered
        && server.connection.accepts_commands()
        && inventory_collector::is_stale(&server)
        && let Err(error) = inventory_collector::collect(&mut server).await?
    {
        outcome.push_str(&format!(", inventaire impossible : {error}"));
    }

    Ok(outcome)
}

async fn check_monitor(mut monitor: Monitor) -> laravel::Result<String> {
    let answered = monitor_checker::check(&mut monitor).await?;

    Ok(describe(answered, monitor.last_error.as_deref()))
}

fn describe(answered: bool, error: Option<&str>) -> String {
    if answered {
        "en ligne".to_owned()
    } else {
        format!("hors ligne, {}", error.unwrap_or("sans explication"))
    }
}

/// Run the named checks, several at a time. One that fails, or even panics, is reported and never stops the others.
async fn run<Check>(checks: impl Iterator<Item = (String, Check)>, console: &mut Console)
where
    Check: Future<Output = laravel::Result<String>> + Send + 'static,
{
    let mut outcomes = stream::iter(checks)
        .map(async |(name, check)| (name, task::spawn(check).await))
        .buffer_unordered(CONCURRENCY);

    while let Some((name, outcome)) = outcomes.next().await {
        match outcome.map_err(laravel::Error::from).flatten() {
            Ok(outcome) => console.line(format!("{name} : {outcome}")),
            Err(error) => {
                console.error(format!("{name} : la vérification a échoué."));
                laravel::report(error);
            }
        }
    }
}
