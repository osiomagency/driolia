use std::collections::BTreeMap;

use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::view::{IntoViewData, View, ViewData};
use serde::{Deserialize, Serialize};

use crate::models::{
    AvailableUpdate, CommandLog, Connection, Inventory, LoginAccount, OpenPort, Permission, Problem, Server,
    ServerStatus, Source,
};
use crate::monitoring::history::{self, History};
use crate::monitoring::metric_catalog::MetricCatalog;
use crate::monitoring::server_charts::{self, ChartGroup, TitledChart};
use crate::services::agent::install;
use crate::services::connect_script::connection_steps;
use crate::services::security_audit::verdict::MAX_INDEX_DAYS;
use crate::support::chart::Chart;
use crate::support::format;
use crate::support::problem_line::{ProblemLine, open_problems};
use crate::support::rights::Rights;
use crate::support::time_range::TimeRange;
use crate::support::units::Unit;

const MAX_COMMANDS: u64 = 50;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Tab {
    #[default]
    Overview,
    Metrics,
    Services,
    Containers,
    Terminal,
    Command,
    History,
    Security,
    Firewall,
    SshAccess,
    Inventory,
    Settings,
}

impl Tab {
    /// In display order. The tabs of a same section share one place in the navigation, and a second row
    /// goes from one to the other.
    const SECTIONS: [(&'static str, &'static [Self]); 8] = [
        ("Aperçu", &[Self::Overview]),
        ("Métriques", &[Self::Metrics]),
        ("Services", &[Self::Services]),
        ("Docker", &[Self::Containers]),
        ("Terminal", &[Self::Terminal, Self::Command, Self::History]),
        ("Sécurité", &[Self::Security, Self::Firewall, Self::SshAccess]),
        ("Inventaire", &[Self::Inventory]),
        ("Réglages", &[Self::Settings]),
    ];

    /// The tabs of its section, itself included.
    fn section(self) -> &'static [Self] {
        Self::SECTIONS
            .into_iter()
            .map(|(_, tabs)| tabs)
            .find(|tabs| tabs.contains(&self))
            .unwrap_or_default()
    }

    fn label(self) -> &'static str {
        match self {
            Self::Overview => "Aperçu",
            Self::Metrics => "Métriques",
            Self::Services => "Services",
            Self::Containers => "Docker",
            Self::Terminal => "Session",
            Self::Command => "Commande",
            Self::History => "Historique",
            Self::Security => "Contrôle",
            Self::Firewall => "Pare-feu",
            Self::SshAccess => "Accès SSH",
            Self::Inventory => "Inventaire",
            Self::Settings => "Réglages",
        }
    }

    /// What opens the tab: one of these permissions, or nothing in particular when there are none.
    fn permissions(self) -> &'static [Permission] {
        match self {
            Self::Terminal | Self::Command => &[Permission::RunCommands],
            Self::Security => &[Permission::ReadSecurity],
            Self::Firewall => &[Permission::ReadSecurity, Permission::ManageFirewall],
            Self::SshAccess => &[Permission::ReadSecurity, Permission::ManageSshAccess],
            // Commands and their output can hold secrets.
            Self::History => &[Permission::ReadCommandHistory],
            Self::Settings => &[
                Permission::ManageServers,
                Permission::DeleteServers,
                Permission::ManageMaintenance,
            ],
            _ => &[],
        }
    }

    fn is_offered_by(self, server: &Server, rights: &Rights) -> bool {
        if rights.refusal(self.permissions()).is_some() {
            return false;
        }

        match self {
            // An agent only answers from time to time: too slow for a session.
            Self::Terminal => !server.connection.is_agent(),
            Self::Command | Self::Security | Self::Firewall | Self::SshAccess => server.connection.accepts_commands(),
            Self::Services => server.has_systemd() && server.connection.accepts_commands(),
            Self::Containers => server.has_docker() && server.connection.accepts_commands(),
            _ => true,
        }
    }
}

/// What the pages about a server show of it, whatever the tab.
#[derive(Serialize)]
struct ServerIdentity {
    id: i64,
    name: String,
    host: Option<String>,
    port: i64,
    username: String,
    connection: Connection,
    connection_label: &'static str,
    accepts_commands: bool,
    /// Who runs the commands of the panel on the server.
    account: String,
    /// Where the panel reaches the server, none when the server is the one that calls.
    address: Option<String>,
    host_key: Option<String>,
    status: ServerStatus,
    server_group_id: Option<i64>,
    last_error: Option<String>,
    /// Only while the maintenance lasts.
    maintenance_until: Option<Timestamp>,
}

impl ServerIdentity {
    fn of(server: &Server) -> Self {
        Self {
            id: server.id,
            name: server.name.clone(),
            host: server.host.clone(),
            port: server.port,
            username: server.username.clone(),
            connection: server.connection,
            connection_label: server.connection.label(),
            accepts_commands: server.connection.accepts_commands(),
            account: server.account().to_owned(),
            address: (!server.connection.is_agent()).then(|| {
                let host = server.host.as_deref().unwrap_or("(adresse à renseigner)");

                format!("{}@{host}:{}", server.username, server.port)
            }),
            host_key: server.host_key.clone(),
            status: server.status,
            server_group_id: server.server_group_id,
            last_error: server.last_error.clone(),
            maintenance_until: server.maintenance_until.filter(|_| server.is_in_maintenance()),
        }
    }
}

/// One place in the navigation of the page.
#[derive(Serialize)]
struct Section {
    label: &'static str,
    /// Those that the server and the role offer, at least one.
    tabs: Vec<(Tab, &'static str)>,
    is_open: bool,
}

impl Section {
    fn all(server: &Server, rights: &Rights, open: Tab) -> Vec<Self> {
        Tab::SECTIONS
            .into_iter()
            .map(|(label, tabs)| Self {
                label,
                tabs: tabs
                    .iter()
                    .filter(|tab| tab.is_offered_by(server, rights))
                    .map(|tab| (*tab, tab.label()))
                    .collect(),
                is_open: tabs.contains(&open),
            })
            .filter(|section| !section.tabs.is_empty())
            .collect()
    }
}

/// `content` holds what the partial of the open tab needs, nothing for the tabs that load themselves.
#[derive(Serialize)]
struct ServerPage {
    title: String,
    server: ServerIdentity,
    sections: Vec<Section>,
    tab: Tab,
    /// Why the tab that was asked for is not the one that is open.
    refusal: Option<String>,
    #[serde(flatten)]
    content: ViewData,
}

/// The page of a server that has not been connected yet.
pub async fn connect(server: &Server) -> laravel::Result<View> {
    Ok(view(
        if server.connection.is_agent() {
            "servers.connect-agent"
        } else {
            "servers.connect"
        },
        data! {
            title => &server.name,
            server => ServerIdentity::of(server),
            steps => connection_steps(server)?,
            agent => install::state(server).await?,
        },
    ))
}

/// Where the installation of an agent stands, asked again and again by the page that connects its server.
pub async fn agent_progress(server: &Server) -> laravel::Result<View> {
    Ok(view(
        "servers.partials.agent-progress",
        data! {
            server => ServerIdentity::of(server),
            agent => install::state(server).await?,
        },
    ))
}

pub async fn show(server: &Server, tab: Tab, range: TimeRange, rights: &Rights) -> laravel::Result<View> {
    let refusal = rights.refusal(tab.permissions());
    let tab = std::iter::once(&tab)
        .chain(tab.section())
        .find(|tab| tab.is_offered_by(server, rights))
        .copied()
        .unwrap_or_default();
    let content = match tab {
        Tab::Overview => Overview::of(server).await?.into_view_data(),
        Tab::Metrics => Metrics::of(server, range).await?.into_view_data(),
        Tab::Inventory => data! { inventory => InventoryReport::of(server) },
        Tab::History => data! { command_logs => command_logs(server).await? },
        Tab::Terminal | Tab::Command => data! { needs_sudo => server.needs_sudo() },
        Tab::Settings => data! {
            steps => connection_steps(server)?,
            agent => install::state(server).await?,
        },
        Tab::Services | Tab::Containers | Tab::Security | Tab::Firewall | Tab::SshAccess => ViewData::new(),
    };

    Ok(view(
        "servers.show",
        ServerPage {
            title: server.name.clone(),
            server: ServerIdentity::of(server),
            sections: Section::all(server, rights, tab),
            tab,
            refusal,
            content,
        },
    ))
}

/// The overview of a server that was just checked, with the parts of the page around it that depend on it.
pub async fn overview(server: &Server, rights: &Rights) -> laravel::Result<View> {
    #[derive(Serialize)]
    struct Refresh {
        server: ServerIdentity,
        #[serde(flatten)]
        overview: Overview,
        is_refresh: bool,
        open_problem_count: u64,
    }

    Ok(view(
        "servers.partials.overview",
        Refresh {
            server: ServerIdentity::of(server),
            overview: Overview::of(server).await?,
            is_refresh: true,
            open_problem_count: Problem::query()
                .filter(Problem::is_open())
                .filter(rights.problems())
                .count()
                .await?,
        },
    ))
}

/// The inventory of a server that was just read again, or the reason why it could not be.
pub fn inventory(server: &Server, failure: Option<String>) -> View {
    view(
        "servers.partials.inventory",
        data! {
            server => ServerIdentity::of(server),
            inventory => InventoryReport::of(server),
            failure,
        },
    )
}

#[derive(Serialize)]
struct Overview {
    /// Why the server is offline, and since when; none when it answers.
    outage: Option<Outage>,
    problems: Vec<ProblemLine>,
    charts: Vec<OverviewChart>,
    volumes: Vec<Volume>,
    details: Vec<(&'static str, String)>,
}

#[derive(Serialize)]
struct Outage {
    reason: String,
    last_seen_at: Option<Timestamp>,
}

#[derive(Serialize)]
struct OverviewChart {
    title: String,
    chart: Chart,
    current: Option<f64>,
    detail: Option<String>,
}

/// A filesystem or the swap.
#[derive(Serialize)]
struct Volume {
    label: String,
    percent: f64,
    detail: String,
    /// The swap may fill up without being a problem.
    is_swap: bool,
}

impl Overview {
    async fn of(server: &Server) -> laravel::Result<Self> {
        let history = History::of_last_hour(&history::recent_samples(server.into()).await?);

        Ok(Self {
            outage: (server.status == ServerStatus::Offline).then(|| Outage {
                reason: server
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "Le serveur ne répond pas.".to_owned()),
                last_seen_at: server.last_seen_at,
            }),
            problems: problems(server).await?,
            charts: overview_charts(server, &history),
            volumes: volumes(server),
            details: details(server),
        })
    }
}

async fn problems(server: &Server) -> laravel::Result<Vec<ProblemLine>> {
    let problems = open_problems().filter(Source::from(server).has_problem()).get().await?;

    problems.iter().map(ProblemLine::of).collect()
}

fn overview_charts(server: &Server, history: &History) -> Vec<OverviewChart> {
    let cores = server.cores();
    let share = |key: &str, title: &str, detail: String| OverviewChart {
        title: title.to_owned(),
        chart: history.chart(&[(key, title)], Unit::Percent, Some(100.0)),
        current: server.metric(key),
        detail: Some(detail),
    };
    let mut charts = vec![
        share(
            "cpu.usage",
            "Processeur",
            format!("{cores} cœur{}", if cores > 1 { "s" } else { "" }),
        ),
        share(
            "memory.used_percent",
            "Mémoire",
            used_of_total(server.metric("memory.used"), server.metric("memory.total")),
        ),
    ];

    charts.extend(
        server_charts::busiest(history)
            .into_iter()
            .map(|TitledChart { title, chart }| OverviewChart {
                title,
                chart,
                current: None,
                detail: None,
            }),
    );

    charts
}

fn volumes(server: &Server) -> Vec<Volume> {
    let mut volumes: Vec<_> = server
        .filesystems()
        .into_iter()
        .map(|filesystem| Volume {
            percent: filesystem.percent,
            detail: used_of_total(Some(filesystem.used), Some(filesystem.total)),
            label: if filesystem.mount == "/" {
                "Disque système".to_owned()
            } else {
                filesystem.mount
            },
            is_swap: false,
        })
        .collect();

    if let Some(total) = server.metric("swap.total").filter(|total| *total > 0.0) {
        volumes.push(Volume {
            label: "Swap".to_owned(),
            percent: server.metric("swap.used_percent").unwrap_or(0.0),
            detail: used_of_total(server.metric("swap.used"), Some(total)),
            is_swap: true,
        });
    }

    volumes
}

fn used_of_total(used: Option<f64>, total: Option<f64>) -> String {
    format!(
        "{} sur {}",
        format::bytes(used.unwrap_or(0.0)),
        format::bytes(total.unwrap_or(0.0))
    )
}

/// What there is to know about the server besides its charts, term by term.
fn details(server: &Server) -> Vec<(&'static str, String)> {
    let info = server.info.clone().unwrap_or_default();
    let load = ["load.1", "load.5", "load.15"]
        .map(|key| format!("{:.2}", server.metric(key).unwrap_or(0.0)).replace('.', ","))
        .join(" / ");
    let containers = server.metric("docker.running").map(|running| {
        let stopped = server.metric("docker.stopped").unwrap_or(0.0);

        format!("{running} sur {}", running + stopped)
    });
    let updates = server.metric("updates.pending").map(|pending| {
        match server.metric("updates.security").filter(|security| *security > 0.0) {
            Some(security) => format!("{pending} dont {security} de sécurité"),
            None => pending.to_string(),
        }
    });
    let known = |text: String| Some(text).filter(|text| !text.is_empty());

    [
        ("Charge 1 / 5 / 15 min", Some(load)),
        (
            "Allumé depuis",
            Some(format::duration(server.metric("system.uptime").unwrap_or(0.0) as i64)),
        ),
        (
            "Connexions TCP",
            server
                .metric("tcp.established")
                .map(|connections| Unit::Count.format(connections)),
        ),
        ("Conteneurs en marche", containers),
        ("Mises à jour", updates),
        (
            "Température",
            server
                .metric("system.temperature")
                .map(|temperature| Unit::Celsius.format(temperature)),
        ),
        ("Système", known(info.os).or_else(|| Some("Linux".to_owned()))),
        (
            "Noyau",
            Some(format!("{} {}", info.kernel, info.arch).trim().to_owned()),
        ),
        ("Nom d'hôte", known(info.hostname)),
        ("Adresse interne", known(info.ip)),
        ("Dernière réponse", Some(last_answer(server))),
    ]
    .into_iter()
    .filter_map(|(term, value)| Some((term, value?)))
    .collect()
}

fn last_answer(server: &Server) -> String {
    match server.last_seen_at {
        None => "jamais".to_owned(),
        Some(seen_at) if seen_at.as_second() == laravel::now().timestamp().as_second() => "à l'instant".to_owned(),
        Some(seen_at) => format::ago(seen_at),
    }
}

#[derive(Serialize)]
struct Metrics {
    range: TimeRange,
    chart_groups: Vec<ChartGroup>,
    latest_metrics: Vec<LatestMetric>,
}

#[derive(Serialize)]
struct LatestMetric {
    label: String,
    key: String,
    value: String,
}

impl Metrics {
    async fn of(server: &Server, range: TimeRange) -> laravel::Result<Self> {
        let catalog = MetricCatalog::load().await?;
        let history = History::of(server.into(), range, None).await?;
        let latest_metrics = catalog
            .describe_all(server.metrics.keys())
            .into_iter()
            .map(|metric| LatestMetric {
                label: metric.full_label(),
                value: metric.unit.format(server.metric(&metric.key)),
                key: metric.key,
            })
            .collect();

        Ok(Self {
            range,
            chart_groups: server_charts::groups(&catalog, &history),
            latest_metrics,
        })
    }
}

#[derive(Serialize)]
struct InventoryReport {
    collected_at: Option<Timestamp>,
    hardware: Vec<(String, String)>,
    addresses: Vec<(String, String)>,
    ports: Vec<ListeningPort>,
    accounts: Vec<LoginAccount>,
    updates: Option<Vec<AvailableUpdate>>,
    /// Why some updates must be missing from this list.
    outdated: Option<String>,
    refresh: UpdateRefresh,
}

/// Whether the panel has the server look for new updates, and how the last time went.
#[derive(Serialize)]
struct UpdateRefresh {
    is_enabled: bool,
    tried_at: Option<Timestamp>,
    error: Option<String>,
}

#[derive(Serialize)]
struct ListeningPort {
    port: i64,
    protocol: String,
    process: String,
    reachable_from: String,
}

impl InventoryReport {
    /// None until the inventory has been read once.
    fn of(server: &Server) -> Option<Self> {
        let inventory = server.inventory.clone()?;

        Some(Self {
            collected_at: server.inventoried_at,
            hardware: hardware(server, &inventory),
            addresses: inventory
                .addresses
                .into_iter()
                .map(|address| (format!("Adresse {}", address.interface), address.address))
                .collect(),
            ports: inventory.ports.into_iter().map(ListeningPort::from).collect(),
            accounts: inventory.accounts,
            updates: inventory.updates,
            outdated: inventory.updates_read_at.and_then(outdated),
            refresh: UpdateRefresh {
                is_enabled: server.refreshes_updates,
                tried_at: server.updates_refreshed_at,
                error: server.updates_refresh_error.clone(),
            },
        })
    }
}

/// A server that does not look for updates believes that it has them all.
fn outdated(read_at: Timestamp) -> Option<String> {
    if read_at == Timestamp::UNIX_EPOCH {
        return Some("Ce serveur n'a encore jamais cherché de mises à jour.".to_owned());
    }

    let days = (laravel::now().timestamp().as_second() - read_at.as_second()) / 86_400;

    (days > MAX_INDEX_DAYS)
        .then(|| format!("Ce serveur n'a pas cherché de mises à jour depuis {days} jours : il en manque sans doute."))
}

impl From<OpenPort> for ListeningPort {
    fn from(port: OpenPort) -> Self {
        let reachable_from = match port.address.as_str() {
            "0.0.0.0" | "*" | "::" => "toutes les adresses".to_owned(),
            address if address == "::1" || address.starts_with("127.") => "le serveur seulement".to_owned(),
            _ => port.address,
        };

        Self {
            port: port.port,
            protocol: port.protocol,
            process: port.process,
            reachable_from,
        }
    }
}

fn hardware(server: &Server, inventory: &Inventory) -> Vec<(String, String)> {
    let known: &BTreeMap<String, String> = &inventory.hardware;
    let read = |key: &str| known.get(key).cloned().unwrap_or_default();
    let cores = server.info.as_ref().map_or(0, |info| info.cores);
    let memory = server.metric("memory.total").unwrap_or(0.0);

    let facts = [
        ("Processeur", read("processor")),
        ("Cœurs", if cores > 0 { cores.to_string() } else { String::new() }),
        (
            "Mémoire",
            if memory > 0.0 {
                format::bytes(memory)
            } else {
                String::new()
            },
        ),
        (
            "Machine",
            format!("{} {}", read("vendor"), read("product")).trim().to_owned(),
        ),
        ("Virtualisation", read("virtualization")),
        ("Fuseau horaire", read("timezone")),
        ("Paquets installés", read("packages")),
        ("Version de Docker", read("docker")),
    ];
    let disks = inventory.disks.iter().map(|disk| {
        let description = format!("{} {}", format::bytes(disk.size as f64), disk.model);

        (format!("Disque {}", disk.name), description.trim().to_owned())
    });

    facts
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(term, value)| (term.to_owned(), value))
        .chain(disks)
        .collect()
}

/// A command as the history tab shows it.
#[derive(Serialize)]
struct PastCommand {
    is_running: bool,
    command: String,
    exit_code: Option<i64>,
    timed_out: bool,
    /// Who ran it, or the name under which it was scheduled.
    author: Option<String>,
    created_at: Timestamp,
    output: Option<String>,
}

async fn command_logs(server: &Server) -> laravel::Result<Vec<PastCommand>> {
    let logs = server
        .command_logs()
        .with((CommandLog::user, CommandLog::scheduled_command))
        .order_by(CommandLog::id.desc())
        .limit(MAX_COMMANDS)
        .get()
        .await?;

    Ok(logs
        .into_iter()
        .map(|log| PastCommand {
            is_running: log.is_running(),
            author: log
                .scheduled_command
                .as_ref()
                .map(|scheduled| format!("Programmée : {}", scheduled.name))
                .or_else(|| log.user.as_ref().map(|user| user.name.clone())),
            command: log.command,
            exit_code: log.exit_code,
            timed_out: log.timed_out,
            created_at: log.created_at,
            output: log.output.filter(|output| !output.trim().is_empty()),
        })
        .collect())
}
