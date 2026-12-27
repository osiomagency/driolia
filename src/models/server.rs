use std::collections::BTreeMap;

use laravel::crypt::Encrypted;
use laravel::db::{self, Json};
use laravel::model::{BelongsTo, Faker, HasMany, IntoCreate, create, factory, model};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::{CommandLog, Monitor, Readings, ServerGroup};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum ServerStatus {
    Pending,
    Online,
    Offline,
}

impl ServerStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "En attente",
            Self::Online => "En ligne",
            Self::Offline => "Hors ligne",
        }
    }
}

/// How the panel reaches the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Connection {
    Ssh,
    /// An agent on the server fetches the commands of the panel and runs them as root.
    Agent,
    /// An agent on the server only sends the metrics, and refuses every command.
    MetricsAgent,
}

impl Connection {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::Agent => "Agent, accès complet",
            Self::MetricsAgent => "Agent, métriques seulement",
        }
    }

    pub fn is_agent(self) -> bool {
        self != Self::Ssh
    }

    pub fn accepts_commands(self) -> bool {
        self != Self::MetricsAgent
    }
}

/// What the server is, as opposed to what it is doing.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, db::Json)]
#[serde(default)]
pub struct ServerInfo {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub cores: i64,
    pub ip: String,
    pub has_docker: bool,
    pub has_systemd: bool,
    pub failed_units: Vec<String>,
}

/// Counters that only grow, kept to be compared with the next reading.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, db::Json)]
#[serde(default)]
pub struct Counters {
    /// The Unix time of the panel when they were read.
    pub read_at: i64,
    pub uptime: f64,
    pub cpu: BTreeMap<String, Vec<i64>>,
    pub disks: BTreeMap<String, Vec<i64>>,
    pub interfaces: BTreeMap<String, Vec<i64>>,
    pub switches: i64,
    pub forks: i64,
    pub retransmits: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, db::Json)]
#[serde(default)]
pub struct Inventory {
    /// processor, vendor, product, virtualization, timezone, docker, packages; missing when unknown.
    pub hardware: BTreeMap<String, String>,
    pub disks: Vec<BlockDevice>,
    pub addresses: Vec<NetworkAddress>,
    pub ports: Vec<OpenPort>,
    pub accounts: Vec<LoginAccount>,
    /// None when the server has no known package manager.
    pub updates: Option<Vec<AvailableUpdate>>,
    /// When the server last asked for new versions, 1970 for never: the updates are only those it knew of then.
    /// None when it does not say.
    pub updates_read_at: Option<Timestamp>,
    /// Sums up the files these updates were read from, see `probe_script`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updates_stamp: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BlockDevice {
    pub name: String,
    pub size: i64,
    pub model: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetworkAddress {
    pub interface: String,
    pub address: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OpenPort {
    pub protocol: String,
    pub address: String,
    pub port: i64,
    pub process: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LoginAccount {
    pub name: String,
    pub uid: i64,
    pub shell: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AvailableUpdate {
    pub name: String,
    pub current: String,
    pub available: String,
    pub security: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Filesystem {
    pub mount: String,
    pub total: f64,
    pub used: f64,
    pub percent: f64,
}

#[model]
pub struct Server {
    pub id: i64,
    pub name: String,
    pub host: Option<String>,
    #[default]
    pub connection: Connection,
    #[default]
    pub port: i64,
    #[default]
    pub username: String,
    #[serde(skip)]
    pub private_key: Encrypted<String>,
    pub public_key: String,
    pub host_key: Option<String>,
    #[serde(skip)]
    pub connect_token: Option<String>,
    #[default]
    pub status: ServerStatus,
    pub info: Option<ServerInfo>,
    #[default]
    pub metrics: Json<Readings>,
    #[serde(skip)]
    pub counters: Option<Counters>,
    pub inventory: Option<Inventory>,
    pub last_error: Option<String>,
    pub last_seen_at: Option<Timestamp>,
    pub last_checked_at: Option<Timestamp>,
    pub inventoried_at: Option<Timestamp>,
    pub last_sampled_at: Option<Timestamp>,
    pub maintenance_until: Option<Timestamp>,
    /// Whether the panel asks this server to look for new updates every day.
    #[default]
    pub refreshes_updates: bool,
    /// When it last asked, whatever came of it.
    pub updates_refreshed_at: Option<Timestamp>,
    pub updates_refresh_error: Option<String>,
    pub server_group_id: Option<i64>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub server_group: BelongsTo<Option<ServerGroup>>,
    #[has_many]
    pub command_logs: HasMany<CommandLog>,
    #[has_many]
    pub monitors: HasMany<Monitor>,
}

impl Server {
    pub fn is_pending(&self) -> bool {
        self.status == ServerStatus::Pending
    }

    pub fn is_online(&self) -> bool {
        self.status == ServerStatus::Online
    }

    /// Whether alerts about this server are silenced for now.
    pub fn is_in_maintenance(&self) -> bool {
        self.maintenance_until
            .is_some_and(|until| until > laravel::now().timestamp())
    }

    /// The account that runs the commands of the panel on the server.
    pub fn account(&self) -> &str {
        match self.connection {
            Connection::Ssh => &self.username,
            Connection::Agent => "root",
            Connection::MetricsAgent => "driolia-agent",
        }
    }

    /// Whether privileged commands must go through sudo on this server.
    pub fn needs_sudo(&self) -> bool {
        self.account() != "root"
    }

    pub fn has_docker(&self) -> bool {
        self.info.as_ref().is_some_and(|info| info.has_docker)
    }

    pub fn has_systemd(&self) -> bool {
        self.info.as_ref().is_some_and(|info| info.has_systemd)
    }

    /// Processor cores, at least one.
    pub fn cores(&self) -> i64 {
        self.info.as_ref().map_or(1, |info| info.cores.max(1))
    }

    /// Read one of the latest metrics, such as "cpu.usage" or "disk.used_percent[/]".
    pub fn metric(&self, key: &str) -> Option<f64> {
        self.metrics.get(key).copied()
    }

    /// The latest state of each filesystem, sorted by mount point, the root first.
    pub fn filesystems(&self) -> Vec<Filesystem> {
        self.metrics
            .iter()
            .filter_map(|(key, total)| {
                let mount = key.strip_prefix("disk.total[")?.strip_suffix(']')?;

                Some(Filesystem {
                    mount: mount.to_owned(),
                    total: *total,
                    used: self.metric(&format!("disk.used[{mount}]")).unwrap_or(0.0),
                    percent: self.metric(&format!("disk.used_percent[{mount}]")).unwrap_or(0.0),
                })
            })
            .collect()
    }
}

#[factory(Server)]
pub struct ServerFactory;

impl ServerFactory {
    /// A connected, healthy server.
    fn definition(fake: &mut Faker) -> impl IntoCreate<Server> {
        let info = ServerInfo {
            hostname: "web-1".into(),
            os: "Ubuntu 24.04.1 LTS".into(),
            kernel: "6.8.0-45-generic".into(),
            arch: "x86_64".into(),
            cores: 4,
            ip: "10.0.0.5".into(),
            has_docker: true,
            has_systemd: true,
            failed_units: Vec::new(),
        };
        let metrics: Readings = [
            ("up", 1.0),
            ("cpu.usage", 12.0),
            ("load.1", 0.42),
            ("load.5", 0.36),
            ("load.15", 0.3),
            ("memory.total", 8_000_000_000.0),
            ("memory.used", 2_000_000_000.0),
            ("memory.used_percent", 25.0),
            ("disk.total[/]", 80_000_000_000.0),
            ("disk.used[/]", 20_000_000_000.0),
            ("disk.free[/]", 60_000_000_000.0),
            ("disk.used_percent[/]", 25.0),
            ("system.uptime", 86_400.0),
            ("system.reboot_required", 0.0),
        ]
        .map(|(key, value)| (key.to_owned(), value))
        .into();

        create!(Server {
            name: fake.unique().word(),
            host: "203.0.113.10",
            port: 22,
            username: "root",
            private_key: "test-private-key",
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyOnly driolia-panel",
            host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKeyOnly",
            status: ServerStatus::Online,
            info,
            metrics,
            inventoried_at: laravel::now(),
            last_seen_at: laravel::now(),
            last_checked_at: laravel::now(),
        })
    }

    /// A server that was added but has not been connected yet.
    pub fn pending(self) -> Self {
        self.state(|server, _| {
            server
                .status(ServerStatus::Pending)
                .host_key(None::<String>)
                .connect_token(laravel::str::random(48))
                .info(None::<ServerInfo>)
                .metrics(Readings::new())
                .last_seen_at(None::<Timestamp>)
                .last_checked_at(None::<Timestamp>)
        })
    }

    /// A connected server whose last check failed.
    pub fn offline(self) -> Self {
        self.state(|server, _| {
            server
                .status(ServerStatus::Offline)
                .last_error("Connection timed out")
                .last_seen_at(laravel::now().timestamp() - 1.hour())
        })
    }

    /// A server connected by an agent with full access. Its key comes with `ServerAgent::factory()`.
    pub fn by_agent(self) -> Self {
        self.state(|server, _| server.connection(Connection::Agent).host(None::<String>))
    }

    /// A server whose agent only sends the metrics.
    pub fn by_metrics_agent(self) -> Self {
        self.state(|server, _| server.connection(Connection::MetricsAgent).host(None::<String>))
    }

    /// A server the panel reaches with an unprivileged account.
    pub fn without_root(self) -> Self {
        self.state(|server, _| server.username("deploy"))
    }
}
