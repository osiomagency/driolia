//! Decides which charts a server page shows, from what its history contains.

use serde::Serialize;

use crate::monitoring::history::History;
use crate::monitoring::metric_catalog::{self, MetricCatalog};
use crate::support::chart::Chart;
use crate::support::units::Unit;

/// As many lines as there are distinguishable colors.
pub const MAX_LINES: usize = 6;

#[derive(Clone, Debug, Serialize)]
pub struct TitledChart {
    pub title: String,
    pub chart: Chart,
}

#[derive(Clone, Debug, Serialize)]
pub struct ChartGroup {
    pub label: String,
    pub charts: Vec<TitledChart>,
}

/// Charts by group, empty ones left out.
pub fn groups(catalog: &MetricCatalog, history: &History) -> Vec<ChartGroup> {
    [
        ("Processeur", processor(history)),
        ("Mémoire", memory(history)),
        ("Disques", disks(history)),
        ("Réseau", network(history)),
        ("Docker", docker(history)),
        ("Système", system(history)),
        ("Personnalisées", custom(catalog, history)),
    ]
    .into_iter()
    .filter(|(_, charts)| !charts.is_empty())
    .map(|(label, charts)| ChartGroup {
        label: label.to_owned(),
        charts,
    })
    .collect()
}

/// The traffic of the busiest interface and of the busiest disk, for the summary of a server.
pub fn busiest(history: &History) -> Vec<TitledChart> {
    let traffic = interface_traffic(history).into_iter().next();
    let throughput = disk_throughput(history).into_iter().next();

    traffic.into_iter().chain(throughput).collect()
}

fn processor(history: &History) -> Vec<TitledChart> {
    [
        together(
            history,
            "Utilisation",
            &[("cpu.usage", "Processeur")],
            Unit::Percent,
            Some(100.0),
        ),
        together(
            history,
            "Répartition",
            &[
                ("cpu.user", "Programmes"),
                ("cpu.system", "Noyau"),
                ("cpu.iowait", "Attente du disque"),
                ("cpu.steal", "Hyperviseur"),
            ],
            Unit::Percent,
            None,
        ),
        together(
            history,
            "Charge",
            &[("load.1", "1 min"), ("load.5", "5 min"), ("load.15", "15 min")],
            Unit::Count,
            None,
        ),
        together(
            history,
            "Temps passé à attendre",
            &[
                ("pressure.cpu", "Le processeur"),
                ("pressure.memory", "La mémoire"),
                ("pressure.io", "Les disques"),
            ],
            Unit::Percent,
            None,
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn memory(history: &History) -> Vec<TitledChart> {
    [
        together(
            history,
            "Utilisation",
            &[("memory.used_percent", "Mémoire"), ("swap.used_percent", "Swap")],
            Unit::Percent,
            Some(100.0),
        ),
        together(
            history,
            "Répartition",
            &[
                ("memory.used", "Utilisée"),
                ("memory.cached", "Cache"),
                ("swap.used", "Swap"),
            ],
            Unit::Bytes,
            None,
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn disks(history: &History) -> Vec<TitledChart> {
    let mut charts = Vec::new();

    charts.extend(per_instance(
        history,
        "Espace utilisé",
        "disk.used_percent",
        Unit::Percent,
        Some(100.0),
    ));
    charts.extend(per_instance(
        history,
        "Inodes utilisés",
        "disk.inodes_percent",
        Unit::Percent,
        Some(100.0),
    ));
    charts.extend(disk_throughput(history));
    charts.extend(pair_per_instance(
        history,
        "Opérations sur",
        [("io.reads", "Lectures"), ("io.writes", "Écritures")],
        Unit::PerSecond,
    ));
    charts.extend(per_instance(
        history,
        "Temps d'occupation",
        "io.busy",
        Unit::Percent,
        Some(100.0),
    ));

    charts
}

fn network(history: &History) -> Vec<TitledChart> {
    let mut charts = interface_traffic(history);

    charts.extend(together(
        history,
        "Connexions TCP",
        &[("tcp.established", "Ouvertes"), ("tcp.time_wait", "En fermeture")],
        Unit::Count,
        None,
    ));
    charts.extend(together(
        history,
        "Retransmissions TCP",
        &[("tcp.retransmits", "Retransmissions")],
        Unit::PerSecond,
        None,
    ));
    charts.extend(per_instance(
        history,
        "Paquets perdus",
        "net.drops",
        Unit::PerSecond,
        None,
    ));
    charts.extend(per_instance(history, "Erreurs", "net.errors", Unit::PerSecond, None));

    charts
}

fn docker(history: &History) -> Vec<TitledChart> {
    [
        per_instance(history, "Processeur par conteneur", "docker.cpu", Unit::Percent, None),
        per_instance(history, "Mémoire par conteneur", "docker.memory", Unit::Bytes, None),
        together(
            history,
            "Conteneurs",
            &[
                ("docker.running", "En marche"),
                ("docker.stopped", "Arrêtés"),
                ("docker.unhealthy", "En mauvaise santé"),
            ],
            Unit::Count,
            None,
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn system(history: &History) -> Vec<TitledChart> {
    let count = |title, lines| together(history, title, lines, Unit::Count, None);

    [
        count("Processus et threads", &[("process.total", "Total")]),
        count(
            "Processus à surveiller",
            &[
                ("process.running", "Actifs"),
                ("process.blocked", "Bloqués"),
                ("process.zombies", "Zombies"),
            ],
        ),
        count("Fichiers ouverts", &[("system.open_files", "Fichiers")]),
        together(
            history,
            "Changements de contexte",
            &[("system.context_switches", "Changements")],
            Unit::PerSecond,
            None,
        ),
        together(
            history,
            "Température",
            &[("system.temperature", "Température")],
            Unit::Celsius,
            None,
        ),
        count("Services en échec", &[("services.failed", "Services")]),
        count(
            "Mises à jour en attente",
            &[("updates.pending", "Toutes"), ("updates.security", "Sécurité")],
        ),
        together(
            history,
            "Serveur joignable",
            &[("up", "Joignable")],
            Unit::State,
            Some(1.0),
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn custom(catalog: &MetricCatalog, history: &History) -> Vec<TitledChart> {
    catalog
        .describe_all(&history.keys_of(metric_catalog::CUSTOM))
        .into_iter()
        .filter_map(|metric| {
            together(
                history,
                &metric.label,
                &[(&metric.key, &metric.label)],
                metric.unit,
                None,
            )
        })
        .collect()
}

fn interface_traffic(history: &History) -> Vec<TitledChart> {
    pair_per_instance(
        history,
        "Trafic de",
        [("net.in", "Entrant"), ("net.out", "Sortant")],
        Unit::BytesPerSecond,
    )
}

fn disk_throughput(history: &History) -> Vec<TitledChart> {
    pair_per_instance(
        history,
        "Débit de",
        [("io.read", "Lecture"), ("io.write", "Écriture")],
        Unit::BytesPerSecond,
    )
}

/// Several metrics on the same chart. `lines` holds the key and the label of each.
fn together(
    history: &History,
    title: &str,
    lines: &[(&str, &str)],
    unit: Unit,
    ceiling: Option<f64>,
) -> Option<TitledChart> {
    let chart = history.chart(lines, unit, ceiling);

    (!chart.is_empty()).then(|| TitledChart {
        title: title.to_owned(),
        chart,
    })
}

/// One line per instance of the same metric, the highest ones when there are too many.
fn per_instance(history: &History, title: &str, metric: &str, unit: Unit, ceiling: Option<f64>) -> Option<TitledChart> {
    let keys = highest_keys(history, metric);
    let lines: Vec<_> = keys.iter().map(|key| (key.as_str(), instance_of(key))).collect();

    together(history, title, &lines, unit, ceiling)
}

/// One chart per instance, the busiest first, with the two directions of the same activity.
fn pair_per_instance(history: &History, title: &str, metrics: [(&str, &str); 2], unit: Unit) -> Vec<TitledChart> {
    highest_keys(history, metrics[0].0)
        .iter()
        .filter_map(|key| {
            let instance = instance_of(key);
            let keys = metrics.map(|(metric, _)| format!("{metric}[{instance}]"));

            together(
                history,
                &format!("{title} {instance}"),
                &[(&keys[0], metrics[0].1), (&keys[1], metrics[1].1)],
                unit,
                None,
            )
        })
        .collect()
}

/// The instances of a metric with the highest averages, as many as a chart can show.
fn highest_keys(history: &History, metric: &str) -> Vec<String> {
    let average = |key: &String| history.summary(key).map_or(0.0, |summary| summary.average);
    let mut keys = history.keys_of(metric);

    keys.sort_by(|left, right| average(right).total_cmp(&average(left)));
    keys.truncate(MAX_LINES);

    keys
}

fn instance_of(key: &str) -> &str {
    metric_catalog::split(key).1.unwrap_or_default()
}
