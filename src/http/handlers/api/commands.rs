use laravel::pagination::Paginator;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;

use super::{check_parameters, per_page};
use crate::models::CommandLog;
use crate::support::rights::Rights;

#[laravel::query]
#[derive(Serialize)]
pub struct Filters {
    server: Option<i64>,
    scheduled_command: Option<i64>,
    since: Option<Timestamp>,
    per_page: Option<u64>,
}

#[derive(Serialize)]
pub struct CommandItem {
    id: i64,
    server_id: i64,
    /// Who ran it. None when the panel did it by itself, or when the account is gone.
    user: Option<String>,
    scheduled_command_id: Option<i64>,
    command: String,
    exit_code: Option<i64>,
    timed_out: bool,
    duration_ms: Option<i64>,
    output: Option<String>,
    created_at: Timestamp,
}

/// Everything that was run on the servers from the panel, the latest first.
pub async fn index(
    rights: Rights,
    Query(filters): Query<Filters>,
    request: Request,
) -> laravel::Result<Json<Paginator<CommandItem>>> {
    check_parameters(&request, &filters)?;

    let mut logs = CommandLog::query()
        .with(CommandLog::user)
        .filter(rights.command_logs())
        .filter(CommandLog::server_id.eq_if_some(filters.server))
        .filter(CommandLog::scheduled_command_id.eq_if_some(filters.scheduled_command));

    if let Some(since) = filters.since {
        logs = logs.filter(CommandLog::created_at.ge(since));
    }

    let logs = logs
        .order_by(CommandLog::id.desc())
        .paginate(per_page(filters.per_page))
        .await?
        .with_query_string()
        .map(|log| CommandItem {
            id: log.id,
            server_id: log.server_id,
            user: log
                .user
                .as_ref()
                .filter(|_| log.scheduled_command_id.is_none())
                .map(|user| user.name.clone()),
            scheduled_command_id: log.scheduled_command_id,
            command: log.command,
            exit_code: log.exit_code,
            timed_out: log.timed_out,
            duration_ms: log.duration_ms,
            output: log.output,
            created_at: log.created_at,
        });

    Ok(Json(logs))
}
