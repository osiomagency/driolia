//! The dashboards to start from, rather than from an empty page.

use laravel::model::create;
use laravel::prelude::*;
use serde::{Deserialize, Serialize};

use crate::models::{AlertOperator, Calculation, Combine, Dashboard, DashboardPanel, PanelKind, PanelSettings};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Template {
    Fleet,
    Server,
    Monitors,
    Empty,
}

/// Kind, title, column, row, width and height of a panel, then what it shows.
type Piece = (PanelKind, Option<&'static str>, [i64; 4], PanelSettings);

impl Template {
    pub const ALL: [Self; 4] = [Self::Fleet, Self::Server, Self::Monitors, Self::Empty];

    pub fn label(self) -> &'static str {
        match self {
            Self::Fleet => "Tous les serveurs",
            Self::Server => "Un serveur en détail",
            Self::Monitors => "Sites et sondes",
            Self::Empty => "Vide",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Fleet => "Processeur, mémoire, disques, trafic, état des serveurs et problèmes en cours.",
            Self::Server => "Jauges et courbes d'un serveur, à choisir en haut du tableau.",
            Self::Monitors => "Temps de réponse, disponibilité et certificats de tes sites.",
            Self::Empty => "Tu ajoutes les panneaux un par un.",
        }
    }

    pub async fn fill(self, dashboard: &Dashboard) -> laravel::Result<()> {
        for (kind, title, [x, y, width, height], settings) in self.pieces() {
            create!(DashboardPanel {
                dashboard_id: dashboard.id,
                kind,
                title: title.map(str::to_owned),
                settings,
                x,
                y,
                width,
                height,
            })
            .await?;
        }

        Ok(())
    }

    fn pieces(self) -> Vec<Piece> {
        use PanelKind::{Bars, Chart, Gauge, Monitors, Problems, Servers, Stat, Table};

        match self {
            Self::Empty => Vec::new(),
            Self::Fleet => vec![
                (
                    Stat,
                    Some("Processeur"),
                    [0, 0, 3, 2],
                    usage("cpu.usage", Combine::Average),
                ),
                (
                    Stat,
                    Some("Mémoire"),
                    [3, 0, 3, 2],
                    usage("memory.used_percent", Combine::Average),
                ),
                (
                    Stat,
                    Some("Disque le plus plein"),
                    [6, 0, 3, 2],
                    usage("disk.used_percent", Combine::Highest),
                ),
                (
                    Stat,
                    Some("Trafic entrant"),
                    [9, 0, 3, 2],
                    metrics(&["net.in"], Combine::Sum),
                ),
                (
                    Chart,
                    Some("Processeur"),
                    [0, 2, 6, 4],
                    metrics(&["cpu.usage"], Combine::Each),
                ),
                (
                    Chart,
                    Some("Mémoire"),
                    [6, 2, 6, 4],
                    metrics(&["memory.used_percent"], Combine::Each),
                ),
                (
                    Bars,
                    Some("Espace disque utilisé"),
                    [0, 6, 4, 4],
                    usage("disk.used_percent", Combine::Each),
                ),
                (Servers, None, [4, 6, 4, 4], PanelSettings::default()),
                (Problems, None, [8, 6, 4, 4], PanelSettings::default()),
            ],
            Self::Server => vec![
                (
                    Gauge,
                    Some("Processeur"),
                    [0, 0, 3, 3],
                    usage("cpu.usage", Combine::Average),
                ),
                (
                    Gauge,
                    Some("Mémoire"),
                    [3, 0, 3, 3],
                    usage("memory.used_percent", Combine::Average),
                ),
                (
                    Gauge,
                    Some("Disque le plus plein"),
                    [6, 0, 3, 3],
                    usage("disk.used_percent", Combine::Highest),
                ),
                (
                    Gauge,
                    Some("Charge par cœur"),
                    [9, 0, 3, 3],
                    PanelSettings {
                        maximum: Some(2.0),
                        ..usage_until("load.per_core", Combine::Average, 1.0, 1.5)
                    },
                ),
                (
                    Chart,
                    Some("Processeur"),
                    [0, 3, 6, 4],
                    metrics(&["cpu.user", "cpu.system", "cpu.iowait"], Combine::Average),
                ),
                (
                    Chart,
                    Some("Mémoire et swap"),
                    [6, 3, 6, 4],
                    metrics(&["memory.used_percent", "swap.used_percent"], Combine::Average),
                ),
                (
                    Chart,
                    Some("Réseau"),
                    [0, 7, 6, 4],
                    metrics(&["net.in", "net.out"], Combine::Sum),
                ),
                (
                    Chart,
                    Some("Disques"),
                    [6, 7, 6, 4],
                    metrics(&["io.read", "io.write"], Combine::Sum),
                ),
            ],
            Self::Monitors => vec![
                (Monitors, None, [0, 0, 4, 4], PanelSettings::default()),
                (
                    Chart,
                    Some("Temps de réponse"),
                    [4, 0, 8, 4],
                    metrics(&["probe.latency"], Combine::Each),
                ),
                (
                    Table,
                    Some("Moyennes de la période"),
                    [0, 4, 8, 4],
                    PanelSettings {
                        calculation: Calculation::Average,
                        ..metrics(&["probe.up", "probe.latency"], Combine::Each)
                    },
                ),
                (
                    Bars,
                    Some("Expiration des certificats"),
                    [8, 4, 4, 4],
                    PanelSettings {
                        worse: Some(AlertOperator::Below),
                        warn_at: Some(30.0),
                        bad_at: Some(14.0),
                        maximum: Some(90.0),
                        ..metrics(&["probe.certificate_days"], Combine::Each)
                    },
                ),
            ],
        }
    }
}

fn metrics(metrics: &[&str], combine: Combine) -> PanelSettings {
    PanelSettings {
        metrics: metrics.iter().map(|metric| (*metric).to_owned()).collect(),
        combine,
        ..PanelSettings::default()
    }
}

/// A share that is worth a look above 80 %, and a hand above 90 %.
fn usage(metric: &str, combine: Combine) -> PanelSettings {
    usage_until(metric, combine, 80.0, 90.0)
}

fn usage_until(metric: &str, combine: Combine, warn_at: f64, bad_at: f64) -> PanelSettings {
    PanelSettings {
        warn_at: Some(warn_at),
        bad_at: Some(bad_at),
        ..metrics(&[metric], combine)
    }
}
