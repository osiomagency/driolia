use std::time::Duration;

use laravel::cache;
use laravel::model::update;
use laravel::prelude::*;

use crate::config::panel::Panel;
use crate::models::{Connection, Counters, CustomMetric, Readings, Server, ServerStatus};
use crate::monitoring::probe_report::ProbeReport;
use crate::monitoring::{probe_script, problem_detector, sample_recorder};
use crate::services::agent;
use crate::services::ssh::{ServerConnectionError, ServerConnector};

/// The least number of seconds between two samples of the same server.
const SAMPLE_INTERVAL: i64 = 50;

/// The age, in seconds, after which counters are too old to tell what is happening now.
const COUNTERS_LIFETIME: i64 = 600;

/// Allowed for the readings that are not essential.
const EXTRAS_TIMEOUT: Duration = Duration::from_secs(40);

const MAX_ERROR_LENGTH: usize = 500;

/// Connect to the server, refresh what the panel knows about it and record whether it answered.
pub async fn check(server: &mut Server) -> laravel::Result<bool> {
    if server.connection == Connection::MetricsAgent {
        return watch(server).await;
    }

    let baseline = recent_counters(server);

    let report = match probe(server, baseline.is_none()).await? {
        Ok(report) => report,
        // An agent that gave news lately is not down for a single command it did not run.
        Err(ServerConnectionError::NoAnswer(reason)) => {
            update!(server {
                last_error: reason,
                last_checked_at: laravel::now(),
            })
            .await?;

            return Ok(false);
        }
        Err(error) => {
            mark_as_unreachable(server, &error).await?;

            return Ok(false);
        }
    };

    // The inventory may have been written while the probe ran: its counts are carried over below.
    if let Some(fresh) = server.fresh().await? {
        *server = fresh;
    }

    record(server, &report, baseline).await?;

    Ok(true)
}

/// Keep the metrics that the agent of a server sent by itself. False when they are not those of a Linux server.
pub async fn receive(server: &mut Server, report: ProbeReport) -> laravel::Result<bool> {
    match report.ensure_linux() {
        Ok(report) => {
            let baseline = recent_counters(server);
            record(server, &report, baseline).await?;

            Ok(true)
        }
        Err(error) => {
            mark_as_unreachable(server, &error).await?;

            Ok(false)
        }
    }
}

/// An agent that only sends its metrics cannot be asked anything: only its silence can be noticed.
async fn watch(server: &mut Server) -> laravel::Result<bool> {
    let Some(reason) = agent::silence(server).await? else {
        return Ok(server.is_online());
    };

    mark_as_unreachable(server, &ServerConnectionError::Failed(reason)).await?;

    Ok(false)
}

/// The server answered: refresh what the panel knows about it.
async fn record(server: &mut Server, report: &ProbeReport, baseline: Option<Counters>) -> laravel::Result<()> {
    let now = laravel::now().timestamp();
    let mut metrics = report.readings(baseline.as_ref(), now.as_second());
    metrics.extend(carried_over(&server.metrics));

    update!(server {
        status: ServerStatus::Online,
        info: report.facts(),
        metrics,
        connect_token: None,
        last_error: None,
        last_seen_at: now,
        last_checked_at: now,
    })
    .await?;

    let counters = report.counters().map(|counters| Counters {
        read_at: now.as_second(),
        ..counters
    });

    sample(server, Sample::Answered(counters)).await
}

/// The last counters, unless they are too old to be compared with.
fn recent_counters(server: &Server) -> Option<Counters> {
    let oldest = laravel::now().timestamp().as_second() - COUNTERS_LIFETIME;

    server.counters.clone().filter(|counters| counters.read_at >= oldest)
}

async fn probe(server: &Server, read_twice: bool) -> laravel::Result<Result<ProbeReport, ServerConnectionError>> {
    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let timeout = laravel::config().section::<Panel>().ssh_probe_timeout;
    let script = probe_script::metrics(read_twice);

    let result = match connector.run(server, &script, None, Some(timeout.into())).await {
        Ok(result) => result,
        Err(error) => return Ok(Err(error)),
    };

    if result.timed_out {
        return Ok(Err(ServerConnectionError::Failed(format!(
            "{} n'a pas répondu à temps.",
            server.name
        ))));
    }

    Ok(ProbeReport::parse(&result.output).ensure_linux())
}

/// A server that never answered stays pending: it is not down, its connection is not finished.
async fn mark_as_unreachable(server: &mut Server, error: &ServerConnectionError) -> laravel::Result<()> {
    let is_pending = server.is_pending();

    update!(server {
        status: if is_pending {
            ServerStatus::Pending
        } else {
            ServerStatus::Offline
        },
        last_error: error.to_string().limit(MAX_ERROR_LENGTH),
        last_checked_at: laravel::now(),
    })
    .await?;

    if is_pending {
        return Ok(());
    }

    sample(server, Sample::Unreachable).await
}

/// What a check has to add to the history.
enum Sample {
    Unreachable,
    Answered(Option<Counters>),
}

/// Add the metrics to the history and compare them with the alert rules, about
/// once a minute however often the server is checked.
async fn sample(server: &mut Server, sample: Sample) -> laravel::Result<()> {
    cache::lock(&format!("sample-server-{}", server.id), 90.seconds())?
        .get(async || {
            if !is_due(server).await? {
                return Ok(());
            }

            let readings = match sample {
                Sample::Unreachable => {
                    update!(server {
                        last_sampled_at: laravel::now()
                    })
                    .await?;

                    [("up".to_owned(), 0.0)].into()
                }
                Sample::Answered(counters) => {
                    let mut metrics = without_extras(&server.metrics);
                    metrics.extend(read_extras(server).await?);

                    update!(server {
                        metrics: &metrics,
                        counters,
                        last_sampled_at: laravel::now(),
                    })
                    .await?;

                    metrics
                }
            };

            sample_recorder::record((&*server).into(), &readings, laravel::now().timestamp()).await?;
            problem_detector::evaluate((&*server).into(), &readings).await
        })
        .await?;

    Ok(())
}

/// Asked to the database: another process may just have sampled the server, or somebody deleted it.
async fn is_due(server: &Server) -> laravel::Result<bool> {
    let Some(server) = Server::find(server.id).await? else {
        return Ok(false);
    };

    let now = laravel::now().timestamp().as_second();

    Ok(server
        .last_sampled_at
        .is_none_or(|sampled_at| !(0..SAMPLE_INTERVAL).contains(&(now - sampled_at.as_second()))))
}

/// Read the containers and the custom metrics. A failure here says nothing about the server itself.
async fn read_extras(server: &Server) -> laravel::Result<Readings> {
    if !server.connection.accepts_commands() {
        return Ok(Readings::new());
    }

    let custom_metrics = CustomMetric::query()
        .filter(CustomMetric::applies_to(server.id))
        .order_by(CustomMetric::id)
        .get()
        .await?;

    if !server.has_docker() && custom_metrics.is_empty() {
        return Ok(Readings::new());
    }

    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let script = probe_script::extras(server, &custom_metrics);

    // What was printed before a timeout is still worth reading.
    let Ok(result) = connector.run(server, &script, None, Some(EXTRAS_TIMEOUT)).await else {
        return Ok(Readings::new());
    };

    let report = ProbeReport::parse(&result.output);
    let mut readings = report.container_readings();
    readings.extend(report.custom_readings());

    Ok(readings)
}

/// Metrics that are not read at every check and keep their value in between.
fn carried_over(metrics: &Readings) -> Readings {
    keep(metrics, |key| is_extra(key) || key.starts_with("updates."))
}

fn without_extras(metrics: &Readings) -> Readings {
    keep(metrics, |key| !is_extra(key))
}

fn is_extra(key: &str) -> bool {
    key.starts_with("docker.") || key.starts_with("custom.")
}

fn keep(metrics: &Readings, is_kept: impl Fn(&str) -> bool) -> Readings {
    metrics
        .iter()
        .filter(|(key, _)| is_kept(key))
        .map(|(key, value)| (key.clone(), *value))
        .collect()
}
