use laravel::db::{self, Condition};
use laravel::model::{BelongsTo, Faker, HasMany, IntoCreate, create, factory, model};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::{AlertOperator, User};
use crate::support::grid::Cell;
use crate::support::scope::Scope;
use crate::support::time_range::TimeRange;

/// A page of panels that an account arranges as it likes.
#[model]
pub struct Dashboard {
    pub id: i64,
    /// None once the account that made it is gone.
    pub user_id: Option<i64>,
    pub name: String,
    /// Every account may look at it. What it shows still depends on the servers that each one sees.
    #[default]
    pub is_shared: bool,
    /// The period it opens on.
    #[default]
    pub range: TimeRange,
    /// The servers it opens on.
    #[default]
    pub scope: Scope,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub user: BelongsTo<Option<User>>,
    #[has_many]
    pub panels: HasMany<DashboardPanel>,
}

impl Dashboard {
    /// `Dashboard::query().filter(Dashboard::is_visible_to(&user))`
    pub fn is_visible_to(user: &User) -> Condition {
        Dashboard::user_id.eq(user.id) | Dashboard::is_shared.eq(true)
    }

    pub fn may_be_seen_by(&self, user: &User) -> bool {
        self.is_shared || self.user_id == Some(user.id)
    }

    /// Its author, and the administrators once it is shared.
    pub fn may_be_changed_by(&self, user: &User) -> bool {
        self.user_id == Some(user.id) || (self.is_shared && user.is_admin())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum PanelKind {
    Chart,
    Stat,
    Gauge,
    Bars,
    Table,
    Servers,
    Monitors,
    Problems,
    Text,
}

impl PanelKind {
    pub const ALL: [Self; 9] = [
        Self::Chart,
        Self::Stat,
        Self::Gauge,
        Self::Bars,
        Self::Table,
        Self::Servers,
        Self::Monitors,
        Self::Problems,
        Self::Text,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chart => "chart",
            Self::Stat => "stat",
            Self::Gauge => "gauge",
            Self::Bars => "bars",
            Self::Table => "table",
            Self::Servers => "servers",
            Self::Monitors => "monitors",
            Self::Problems => "problems",
            Self::Text => "text",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Chart => "Courbe",
            Self::Stat => "Valeur",
            Self::Gauge => "Jauge",
            Self::Bars => "Barres",
            Self::Table => "Tableau",
            Self::Servers => "Serveurs",
            Self::Monitors => "Sondes",
            Self::Problems => "Problèmes",
            Self::Text => "Note",
        }
    }

    /// Its name in the `ui.icon` component.
    pub fn icon(self) -> &'static str {
        match self {
            Self::Chart => "chart",
            Self::Stat => "hash",
            Self::Gauge => "gauge",
            Self::Bars => "bars",
            Self::Table => "table",
            Self::Servers => "server",
            Self::Monitors => "activity",
            Self::Problems => "alert",
            Self::Text => "text",
        }
    }

    pub fn reads_metrics(self) -> bool {
        matches!(self, Self::Chart | Self::Stat | Self::Gauge | Self::Bars | Self::Table)
    }

    /// How many metrics it can show.
    pub fn max_metrics(self) -> usize {
        match self {
            Self::Chart | Self::Table => 4,
            Self::Stat | Self::Gauge | Self::Bars => 1,
            _ => 0,
        }
    }

    /// The columns and the rows that a new panel takes.
    pub fn default_size(self) -> (i64, i64) {
        match self {
            Self::Chart | Self::Table | Self::Problems => (6, 4),
            Self::Stat => (3, 2),
            Self::Gauge => (3, 3),
            Self::Bars | Self::Servers | Self::Monitors => (4, 4),
            Self::Text => (4, 2),
        }
    }
}

/// What to do of the lines of several servers, disks or interfaces.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Combine {
    /// One line each.
    #[default]
    Each,
    Average,
    Sum,
    Highest,
    Lowest,
}

impl Combine {
    pub const ALL: [Self; 5] = [Self::Each, Self::Average, Self::Sum, Self::Highest, Self::Lowest];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Each => "each",
            Self::Average => "average",
            Self::Sum => "sum",
            Self::Highest => "highest",
            Self::Lowest => "lowest",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Each => "Une courbe pour chacun",
            Self::Average => "La moyenne",
            Self::Sum => "La somme",
            Self::Highest => "Le plus élevé",
            Self::Lowest => "Le plus bas",
        }
    }

    /// None when there is nothing to combine.
    pub fn of(self, values: &[f64]) -> Option<f64> {
        if values.is_empty() {
            return None;
        }

        Some(match self {
            Self::Each | Self::Average => values.iter().sum::<f64>() / values.len() as f64,
            Self::Sum => values.iter().sum(),
            Self::Highest => values.iter().copied().fold(f64::NEG_INFINITY, f64::max),
            Self::Lowest => values.iter().copied().fold(f64::INFINITY, f64::min),
        })
    }
}

/// The figure that sums up a line over the period.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Calculation {
    #[default]
    Last,
    Average,
    Highest,
    Lowest,
}

impl Calculation {
    pub const ALL: [Self; 4] = [Self::Last, Self::Average, Self::Highest, Self::Lowest];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Last => "last",
            Self::Average => "average",
            Self::Highest => "highest",
            Self::Lowest => "lowest",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Last => "La valeur actuelle",
            Self::Average => "La moyenne de la période",
            Self::Highest => "Le maximum de la période",
            Self::Lowest => "Le minimum de la période",
        }
    }
}

/// What a panel shows. Each kind only reads what concerns it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, db::Json)]
#[serde(default)]
pub struct PanelSettings {
    pub metrics: Vec<String>,
    /// Only this disk, interface or container.
    pub instance: Option<String>,
    /// `Scope::value()`, or None to follow the choice at the top of the dashboard.
    pub scope: Option<String>,
    /// Only this monitor, for the metrics of the monitors.
    pub monitor_id: Option<i64>,
    pub combine: Combine,
    pub calculation: Calculation,
    /// On which side of the thresholds things get worse.
    pub worse: Option<AlertOperator>,
    pub warn_at: Option<f64>,
    pub bad_at: Option<f64>,
    /// The top of the scale, chosen from the data when None.
    pub maximum: Option<f64>,
    pub hides_legend: bool,
    pub text: Option<String>,
}

#[model]
pub struct DashboardPanel {
    pub id: i64,
    pub dashboard_id: i64,
    pub kind: PanelKind,
    /// Named after its metrics when None.
    pub title: Option<String>,
    pub settings: PanelSettings,
    pub x: i64,
    pub y: i64,
    pub width: i64,
    pub height: i64,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub dashboard: BelongsTo<Dashboard>,
}

impl DashboardPanel {
    /// As many as a page can draw without being slow.
    pub const MAX_PER_DASHBOARD: usize = 40;

    /// Whether its servers can be chosen: a note has none, and a panel about one monitor does not look at them.
    pub fn shows_servers(&self) -> bool {
        self.kind != PanelKind::Text && self.settings.monitor_id.is_none()
    }

    pub fn cell(&self) -> Cell {
        Cell {
            id: self.id,
            x: self.x,
            y: self.y,
            width: self.width,
            height: self.height,
        }
    }
}

#[factory(Dashboard)]
pub struct DashboardFactory;

impl DashboardFactory {
    /// A dashboard that only its author sees. Pass `user: &user`.
    fn definition(fake: &mut Faker) -> impl IntoCreate<Dashboard> {
        create!(Dashboard {
            name: fake.unique().word(),
        })
    }

    pub fn shared(self) -> Self {
        self.state(|dashboard, _| dashboard.is_shared(true))
    }
}

#[factory(DashboardPanel)]
pub struct DashboardPanelFactory;

impl DashboardPanelFactory {
    /// The processor of every server.
    fn definition(_fake: &mut Faker) -> impl IntoCreate<DashboardPanel> {
        let settings = PanelSettings {
            metrics: vec!["cpu.usage".to_owned()],
            ..PanelSettings::default()
        };

        create!(DashboardPanel {
            dashboard: Dashboard::factory(),
            kind: PanelKind::Chart,
            settings,
            x: 0,
            y: 0,
            width: 6,
            height: 4,
        })
    }
}
