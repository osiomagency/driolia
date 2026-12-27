//! The read-only JSON API. Each answer is written out field by field, so that a new column never leaks through it.
//!
//! The modules that would share the name of a page are prefixed: `route("servers::index")` must keep a single meaning
//! in the views.

use laravel::prelude::*;
use laravel::validation::InvalidInput;
use serde::Serialize;

use crate::services::ssh::ServerConnectionError;
use crate::support::scope::Scope;

pub mod api_alert_rules;
pub mod api_channels;
pub mod api_custom_metrics;
pub mod api_monitors;
pub mod api_problems;
pub mod api_scheduled_commands;
pub mod api_server_containers;
pub mod api_server_groups;
pub mod api_server_processes;
pub mod api_server_services;
pub mod api_servers;
pub mod api_users;
pub mod commands;
pub mod histories;
mod history;
pub mod me;
pub mod metrics;
pub mod monitor_history;
pub mod monitor_samples;
pub mod overview;
mod samples;
pub mod server_container_logs;
pub mod server_history;
pub mod server_samples;
pub mod server_service_logs;

const DEFAULT_PER_PAGE: u64 = 50;
const MAX_PER_PAGE: u64 = 200;

/// Read by the paginators themselves.
const PAGINATION: [&str; 2] = ["page", "cursor"];

/// A list that comes whole, in the same place as in the paginated ones.
#[derive(Serialize)]
pub struct List<T> {
    data: Vec<T>,
}

impl<T> List<T> {
    fn json(data: impl IntoIterator<Item = T>) -> Json<Self> {
        Json(Self {
            data: data.into_iter().collect(),
        })
    }
}

/// What a rule, a scheduled command or a custom metric applies to.
#[derive(Serialize)]
pub struct Targets {
    every_server: bool,
    server_ids: Vec<i64>,
    server_group_ids: Vec<i64>,
    /// From the time there could only be one of them. None when there are several.
    server_id: Option<i64>,
    server_group_id: Option<i64>,
}

impl Targets {
    fn of(scope: &Scope) -> Self {
        let (server_ids, server_group_ids) = (scope.server_ids(), scope.server_group_ids());
        let is_alone = scope.targets().len() == 1;

        Self {
            every_server: scope.is_everything(),
            server_id: server_ids.first().copied().filter(|_| is_alone),
            server_group_id: server_group_ids.first().copied().filter(|_| is_alone),
            server_ids,
            server_group_ids,
        }
    }
}

fn per_page(asked: Option<u64>) -> u64 {
    asked.unwrap_or(DEFAULT_PER_PAGE).clamp(1, MAX_PER_PAGE)
}

/// Refuses the parameters that `Query` dropped. A page can ignore a filter it does not understand,
/// but a script would take the whole list for the filtered one.
fn check_parameters(request: &Request, filters: &impl Serialize) -> laravel::Result<()> {
    let filters = serde_json::to_value(filters)?;
    let mut errors = InvalidInput::new();
    let mut is_valid = true;

    for (name, value) in url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes()) {
        if value.is_empty() || PAGINATION.contains(&name.as_ref()) {
            continue;
        }

        let message = match filters.get(name.as_ref()) {
            Some(value) if !value.is_null() => continue,
            Some(_) => "Valeur non valide.",
            None => "Paramètre inconnu.",
        };

        errors.add(name.into_owned(), message);
        is_valid = false;
    }

    if is_valid { Ok(()) } else { Err(errors.into()) }
}

/// What a server answered, or a 502 that says why it could not.
fn reached<T>(answer: Result<T, ServerConnectionError>) -> laravel::Result<T> {
    answer.map_err(|error| laravel::abort_with(502, error.to_string()))
}
