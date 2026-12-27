use laravel::db::Json;
use laravel::model::{BelongsTo, Faker, IntoCreate, create, factory, model};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::{Readings, Server, ServerStatus};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum MonitorType {
    Http,
    Tcp,
}

impl MonitorType {
    pub fn label(self) -> &'static str {
        match self {
            Self::Http => "Site ou API (HTTP)",
            Self::Tcp => "Port TCP",
        }
    }
}

/// A site, an API or a port the panel calls itself to see whether it answers.
#[model]
pub struct Monitor {
    pub id: i64,
    pub server_id: Option<i64>,
    pub name: String,
    #[column("type")]
    #[serde(rename = "type")]
    pub kind: MonitorType,
    pub target: String,
    pub expected_status: Option<i64>,
    pub expected_text: Option<String>,
    #[default]
    pub is_enabled: bool,
    #[default]
    pub status: ServerStatus,
    #[default]
    pub metrics: Json<Readings>,
    pub last_error: Option<String>,
    pub last_checked_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub server: BelongsTo<Option<Server>>,
}

impl Monitor {
    pub fn is_pending(&self) -> bool {
        self.status == ServerStatus::Pending
    }

    pub fn is_online(&self) -> bool {
        self.status == ServerStatus::Online
    }

    pub fn metric(&self, key: &str) -> Option<f64> {
        self.metrics.get(key).copied()
    }

    /// The group of the server it belongs to.
    pub async fn server_group_id(&self) -> laravel::Result<Option<i64>> {
        let Some(server_id) = self.server_id else {
            return Ok(None);
        };

        Ok(Server::find(server_id).await?.and_then(|server| server.server_group_id))
    }

    /// Whether the server it belongs to is in maintenance.
    pub async fn is_in_maintenance(&self) -> laravel::Result<bool> {
        let Some(server_id) = self.server_id else {
            return Ok(false);
        };

        Ok(Server::find(server_id)
            .await?
            .is_some_and(|server| server.is_in_maintenance()))
    }
}

#[factory(Monitor)]
pub struct MonitorFactory;

impl MonitorFactory {
    /// A site that answers.
    fn definition(fake: &mut Faker) -> impl IntoCreate<Monitor> {
        let name = fake.unique().word();
        let metrics: Readings = [("probe.up".to_owned(), 1.0), ("probe.latency".to_owned(), 84.0)].into();

        create!(Monitor {
            target: format!("https://{name}.example.com"),
            name,
            kind: MonitorType::Http,
            status: ServerStatus::Online,
            metrics,
            last_checked_at: laravel::now(),
        })
    }

    /// A monitor that only checks whether a port is open.
    pub fn tcp(self, target: &str) -> Self {
        let target = target.to_owned();

        self.state(move |monitor, _| monitor.kind(MonitorType::Tcp).target(&target))
    }
}
