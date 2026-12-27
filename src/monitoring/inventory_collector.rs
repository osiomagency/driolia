//! Reads what changes slowly on a server: hardware, addresses, open ports, accounts, pending updates.

use std::time::Duration;

use laravel::model::update;
use laravel::prelude::*;

use crate::models::{Inventory, Readings, Server};
use crate::monitoring::probe_report::ProbeReport;
use crate::monitoring::probe_script;
use crate::services::ssh::{ServerConnectionError, ServerConnector};

/// Asking a package manager for updates can take a while.
const TIMEOUT: Duration = Duration::from_secs(90);

pub fn is_stale(server: &Server) -> bool {
    let an_hour_ago = laravel::now().timestamp() - 1.hour();

    server.inventoried_at.is_none_or(|read_at| read_at <= an_hour_ago)
}

pub async fn collect(server: &mut Server) -> laravel::Result<Result<(), ServerConnectionError>> {
    // Recorded first: a server that fails to answer is asked again in an hour, not every minute.
    update!(server {
        inventoried_at: laravel::now()
    })
    .await?;

    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let script = probe_script::inventory(server);

    let result = match connector.run(server, &script, None, Some(TIMEOUT)).await {
        Ok(result) => result,
        Err(error) => return Ok(Err(error)),
    };

    if result.timed_out {
        return Ok(Err(ServerConnectionError::Failed(format!(
            "{} n'a pas fourni son inventaire à temps.",
            server.name
        ))));
    }

    // This took a while: newer metrics may have been written in the meantime.
    if let Some(fresh) = server.fresh().await? {
        *server = fresh;
    }

    record(server, &ProbeReport::parse(&result.output)).await?;

    Ok(Ok(()))
}

/// Keep the inventory a server printed.
pub async fn record(server: &mut Server, report: &ProbeReport) -> laravel::Result<()> {
    let mut inventory = report.inventory();

    if report.has_same_updates() {
        inventory.updates = server.inventory.as_ref().and_then(|known| known.updates.clone());
    }

    // Without the updates it stands for, the stamp would keep the next inventory from asking for them.
    if inventory.updates.is_none() {
        inventory.updates_stamp = None;
    }

    let mut metrics = server.metrics.0.clone();
    metrics.extend(update_counts(&inventory));

    update!(server {
        inventory,
        metrics,
        inventoried_at: laravel::now(),
    })
    .await?;

    Ok(())
}

fn update_counts(inventory: &Inventory) -> Readings {
    let Some(updates) = &inventory.updates else {
        return Readings::new();
    };
    let security = updates.iter().filter(|update| update.security).count();

    [
        ("updates.pending".to_owned(), updates.len() as f64),
        ("updates.security".to_owned(), security as f64),
    ]
    .into()
}
