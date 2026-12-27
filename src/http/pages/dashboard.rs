use std::collections::{BTreeMap, HashMap};
use std::slice;

use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::view::View;
use serde::Serialize;

use crate::models::{CommandLog, Permission, Problem, Resolution, Server, ServerStatus};
use crate::monitoring::history::{History, Point};
use crate::services::agent;
use crate::support::chart::Chart;
use crate::support::fleet_summary::FleetSummary;
use crate::support::problem_line::{ProblemLine, open_problems};
use crate::support::rights::Rights;
use crate::support::time_range::TimeRange;
use crate::support::units::Unit;

const MAX_PROBLEMS: u64 = 8;
const MAX_COMMANDS: u64 = 6;

/// Older figures are read again as soon as the dashboard opens.
const FRESH_SECONDS: i64 = 20;

const PROCESSOR: &str = "cpu.usage";

/// With fewer quarters than this, the last hour says more than the last day.
const MIN_QUARTERS: usize = 4;

/// Servers are not read at the same second: wide enough for each step of the last hour to hold them all.
const HOUR_STEP_SECONDS: i64 = 300;

/// A server in the list of the dashboard.
#[derive(Serialize)]
struct ServerRow {
    id: i64,
    name: String,
    address: String,
    status: ServerStatus,
    server_group_id: Option<i64>,
    last_seen_at: Option<Timestamp>,
    usage: Option<Usage>,
    refresh_now: bool,
}

/// What a server that answers is using.
#[derive(Serialize)]
struct Usage {
    cpu: Option<f64>,
    cpu_history: Chart,
    memory_percent: f64,
    memory_total: Option<f64>,
    disk_percent: f64,
    disk_total: Option<f64>,
    uptime: Option<f64>,
}

/// How busy the processors of the whole fleet were.
#[derive(Serialize)]
struct FleetLoad {
    range: TimeRange,
    chart: Chart,
}

#[derive(Serialize)]
struct RecentCommand {
    is_running: bool,
    server_id: i64,
    server_name: String,
    command: String,
    exit_code: Option<i64>,
    timed_out: bool,
    created_at: Timestamp,
}

pub async fn show(rights: &Rights) -> laravel::Result<View> {
    let servers = Server::query()
        .filter(rights.servers())
        .order_by(Server::name)
        .order_by(Server::id)
        .get()
        .await?;
    let histories = processor_histories(&servers).await?;
    let summary = FleetSummary::of(&servers);
    let rows: Vec<_> = servers
        .iter()
        .map(|server| ServerRow::of(server, &histories, needs_refresh(server)))
        .collect();

    Ok(view(
        "servers.index",
        data! {
            title => "Vue d'ensemble",
            servers => rows,
            load => FleetLoad::of(&servers, &histories, &summary).await?,
            summary,
            problems => problems(rights).await?,
            recent_commands => recent_commands(&servers, rights).await?,
            agent_updates => match rights.can(Permission::ManageServers) {
                true => Some(agent::update::fleet(rights).await?),
                false => None,
            },
        },
    ))
}

/// The row of a server that was just checked, with the parts of the layout that depend on it.
pub async fn refreshed_row(server: &Server, rights: &Rights) -> laravel::Result<View> {
    let histories = processor_histories(slice::from_ref(server)).await?;

    Ok(view(
        "servers.partials.row",
        data! {
            server => ServerRow::of(server, &histories, false),
            is_refresh => true,
            open_problem_count => Problem::query()
                .filter(Problem::is_open())
                .filter(rights.problems())
                .count()
                .await?,
        },
    ))
}

impl ServerRow {
    fn of(server: &Server, histories: &HashMap<i64, History>, refresh_now: bool) -> Self {
        let host = server.host.as_deref().filter(|host| !host.is_empty());
        let mut address = host.unwrap_or("adresse à détecter").to_owned();

        if server.port != 22 {
            address.push_str(&format!(":{}", server.port));
        }

        if server.connection.is_agent() {
            server.connection.label().clone_into(&mut address);
        }

        Self {
            id: server.id,
            name: server.name.clone(),
            address,
            status: server.status,
            server_group_id: server.server_group_id,
            last_seen_at: server.last_seen_at,
            usage: histories
                .get(&server.id)
                .filter(|_| server.is_online())
                .map(|history| Usage::of(server, history)),
            refresh_now,
        }
    }
}

impl FleetLoad {
    /// Over the last day, or over the last hour while the panel is too young to fill a day.
    async fn of(
        servers: &[Server],
        last_hour: &HashMap<i64, History>,
        summary: &FleetSummary,
    ) -> laravel::Result<Self> {
        let range = TimeRange::Day;
        let resolution = range.overview_resolution();
        let last_day = History::of_servers(servers, &[PROCESSOR], range, resolution).await?;
        let points = average_load(servers, &last_day, resolution.seconds());

        Ok(if points.len() >= MIN_QUARTERS {
            Self::draw(points, range, resolution.seconds(), summary)
        } else {
            let points = average_load(servers, last_hour, HOUR_STEP_SECONDS);

            Self::draw(points, TimeRange::Hour, HOUR_STEP_SECONDS, summary)
        })
    }

    fn draw(mut points: Vec<Point>, range: TimeRange, step: i64, summary: &FleetSummary) -> Self {
        let end = laravel::now().timestamp().as_second();

        // The line ends on the figure shown next to it.
        if !points.is_empty() && summary.online > 0 {
            points.push(point_at(end, summary.cpu_percent as f64));
        }

        let series = if points.is_empty() {
            BTreeMap::new()
        } else {
            BTreeMap::from([(PROCESSOR.to_owned(), points)])
        };
        let history = History {
            series,
            start: end - range.seconds(),
            end,
            gap_seconds: step * 5 / 2,
            step,
        };

        Self {
            range,
            chart: history.chart(&[(PROCESSOR, "Processeur")], Unit::Percent, None),
        }
    }
}

impl Usage {
    fn of(server: &Server, history: &History) -> Self {
        Self {
            cpu: server.metric(PROCESSOR),
            cpu_history: history.chart(&[(PROCESSOR, "Processeur")], Unit::Percent, Some(100.0)),
            memory_percent: server.metric("memory.used_percent").unwrap_or(0.0),
            memory_total: server.metric("memory.total"),
            disk_percent: server.metric("disk.used_percent[/]").unwrap_or(0.0),
            disk_total: server.metric("disk.total[/]"),
            uptime: server.metric("system.uptime"),
        }
    }
}

fn needs_refresh(server: &Server) -> bool {
    let oldest = laravel::now().timestamp() - FRESH_SECONDS.seconds();

    !server.is_pending() && server.last_checked_at.is_none_or(|checked_at| checked_at < oldest)
}

/// How busy the processor of each server was over the last hour, read at once.
async fn processor_histories(servers: &[Server]) -> laravel::Result<HashMap<i64, History>> {
    History::of_servers(servers, &[PROCESSOR], TimeRange::Hour, Resolution::Minute).await
}

/// The load of the servers at each step, where a server weighs as much as it has cores, like in `FleetSummary`.
fn average_load(servers: &[Server], histories: &HashMap<i64, History>, step: i64) -> Vec<Point> {
    let mut moments: BTreeMap<i64, (f64, f64)> = BTreeMap::new();

    for server in servers {
        let cores = server.cores() as f64;
        let points = histories
            .get(&server.id)
            .and_then(|history| history.series.get(PROCESSOR));

        for point in points.into_iter().flatten() {
            let (load, total_cores) = moments.entry(point.time.div_euclid(step) * step).or_default();

            *load += point.average * cores;
            *total_cores += cores;
        }
    }

    moments
        .into_iter()
        .map(|(time, (load, total_cores))| point_at(time, load / total_cores))
        .collect()
}

fn point_at(time: i64, value: f64) -> Point {
    Point {
        time,
        average: value,
        lowest: value,
        highest: value,
        count: 1,
    }
}

async fn problems(rights: &Rights) -> laravel::Result<Vec<ProblemLine>> {
    let problems = open_problems()
        .filter(rights.problems())
        .limit(MAX_PROBLEMS)
        .get()
        .await?;

    problems.iter().map(ProblemLine::of).collect()
}

async fn recent_commands(servers: &[Server], rights: &Rights) -> laravel::Result<Vec<RecentCommand>> {
    // Commands can hold secrets.
    if !rights.can(Permission::ReadCommandHistory) {
        return Ok(Vec::new());
    }

    let names: HashMap<i64, &str> = servers.iter().map(|server| (server.id, server.name.as_str())).collect();
    // What people did: the scheduled commands would push it out of the list.
    let logs = CommandLog::query()
        .filter(CommandLog::scheduled_command_id.is_null())
        .filter(rights.command_logs())
        .order_by(CommandLog::id.desc())
        .limit(MAX_COMMANDS)
        .get()
        .await?;

    Ok(logs
        .into_iter()
        .map(|log| RecentCommand {
            is_running: log.is_running(),
            server_id: log.server_id,
            server_name: names.get(&log.server_id).copied().unwrap_or_default().to_owned(),
            command: log.command,
            exit_code: log.exit_code,
            timed_out: log.timed_out,
            created_at: log.created_at,
        })
        .collect())
}
