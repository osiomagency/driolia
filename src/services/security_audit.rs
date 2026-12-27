//! Looks for the weak points of a server, and marks it.
//!
//! A check runs one script that only reads (`audit.sh`) and keeps what it said (`facts`). The verdict is drawn
//! from these facts each time it is shown, so that accepting a risk changes the mark at once.

pub mod facts;
mod nft_filter;
mod packet_filter;
mod sensitive_services;
pub mod verdict;

use std::collections::HashMap;
use std::time::Duration;

use laravel::cache;
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::stream::{self, StreamExt};
use laravel::task;

use crate::models::{Connection, SecurityCheck, SecurityException, Server, ServerStatus};
use crate::services::security_audit::verdict::Verdict;
use crate::services::ssh::ServerConnector;

/// The script takes a second or two; a package manager that is stuck, much longer.
const TIMEOUT: Duration = Duration::from_secs(75);

/// How many servers are checked at the same time.
const CONCURRENCY: usize = 6;

/// A server is checked again a day after its last check, or an hour after one that failed.
const INTERVAL_HOURS: i64 = 24;
const RETRY_HOURS: i64 = 1;

/// Those that are due wait for the next turn of the schedule beyond that, which spreads them over the day.
const MAX_AT_ONCE: usize = 10;

const MAX_ERROR_LENGTH: usize = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// Somebody else, or the schedule, is already checking this server.
    AlreadyRunning,
    Failed(String),
}

/// Check a server now. Nothing goes to its history of commands, like the metrics.
pub async fn run(server: &Server) -> laravel::Result<Outcome> {
    let outcome = cache::lock(&format!("security-check-{}", server.id), 2.minutes())?
        .get(async || {
            let mut check = check_of(server).await?;

            update!(check {
                started_at: laravel::now(),
                ended_at: None::<laravel::time::Timestamp>,
            })
            .await?;

            let result = read(server, &check).await?;
            let now = laravel::now();

            Ok(match result {
                Ok(facts) => {
                    update!(check {
                        facts,
                        checked_at: &now,
                        ended_at: &now,
                        last_error: None,
                    })
                    .await?;

                    Outcome::Done
                }
                Err(reason) => {
                    let reason = reason.limit(MAX_ERROR_LENGTH);

                    update!(check {
                        ended_at: &now,
                        last_error: &reason,
                    })
                    .await?;

                    Outcome::Failed(reason)
                }
            })
        })
        .await?;

    Ok(outcome.unwrap_or(Outcome::AlreadyRunning))
}

/// Say that these servers are about to be checked, for the pages that show it.
pub async fn announce(servers: &[Server]) -> laravel::Result<()> {
    for server in servers {
        let mut check = check_of(server).await?;

        update!(check {
            started_at: laravel::now(),
            ended_at: None::<laravel::time::Timestamp>,
        })
        .await?;
    }

    Ok(())
}

/// Check these servers, several at a time. One that fails never stops the others.
pub async fn run_all(servers: Vec<Server>) -> laravel::Result<()> {
    let mut outcomes = stream::iter(servers)
        .map(async |server| task::spawn(async move { run(&server).await }).await)
        .buffer_unordered(CONCURRENCY);

    while let Some(outcome) = outcomes.next().await {
        if let Err(error) = outcome.map_err(laravel::Error::from).flatten() {
            laravel::report(error);
        }
    }

    Ok(())
}

/// The servers that a check can reach: those that were connected at least once and accept commands.
pub fn is_possible(server: &Server) -> bool {
    !server.is_pending() && server.last_seen_at.is_some() && server.connection.accepts_commands()
}

/// The servers whose turn has come, those that waited the longest first.
pub async fn due() -> laravel::Result<Vec<Server>> {
    let now = laravel::now().timestamp();
    let checks: HashMap<i64, SecurityCheck> = SecurityCheck::query()
        .get()
        .await?
        .into_iter()
        .map(|check| (check.server_id, check))
        .collect();
    let mut servers = Server::query()
        .filter(Server::status.eq(ServerStatus::Online))
        .filter(Server::connection.ne(Connection::MetricsAgent))
        .order_by(Server::id)
        .get()
        .await?;

    servers.retain(|server| {
        is_possible(server)
            && checks.get(&server.id).is_none_or(|check| {
                check
                    .checked_at
                    .is_none_or(|checked_at| checked_at <= now - INTERVAL_HOURS.hours())
                    && check
                        .started_at
                        .is_none_or(|started_at| started_at <= now - RETRY_HOURS.hours())
            })
    });
    servers.sort_by_key(|server| checks.get(&server.id).and_then(|check| check.checked_at));
    servers.truncate(MAX_AT_ONCE);

    Ok(servers)
}

/// What the last check of a server is worth now, or None when it was never checked.
pub fn verdict(server: &Server, check: &SecurityCheck, exceptions: &[SecurityException]) -> Option<Verdict> {
    Some(Verdict::of(
        server,
        check.facts.as_ref()?,
        check.checked_at?,
        exceptions,
    ))
}

async fn check_of(server: &Server) -> laravel::Result<SecurityCheck> {
    SecurityCheck::first_or_create(
        SecurityCheck::server_id.eq(server.id),
        create!(SecurityCheck { server_id: server.id }),
    )
    .await
}

/// The inner error is written for the person who asked for the check.
async fn read(server: &Server, check: &SecurityCheck) -> laravel::Result<Result<crate::models::SecurityFacts, String>> {
    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let result = match connector.run(server, &facts::command(), None, Some(TIMEOUT)).await {
        Ok(result) => result,
        Err(error) => return Ok(Err(error.to_string())),
    };

    if result.timed_out {
        return Ok(Err(format!("{} n'a pas fini son contrôle à temps.", server.name)));
    }

    let now = laravel::now().timestamp().as_second();

    Ok(facts::read(&result.output, check.facts.as_ref(), now)
        .ok_or_else(|| format!("{} n'a pas donné de résultat lisible.", server.name)))
}
