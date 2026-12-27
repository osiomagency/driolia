use serde::Serialize;

use crate::models::CustomMetric;
use crate::support::rights::Rights;
use crate::support::units::Unit;

/// The name of the metrics defined by the people who use the panel, "custom.value[12]".
pub const CUSTOM: &str = "custom.value";

const CUSTOM_GROUP: &str = "Personnalisées";
const MONITOR_GROUP: &str = "Sondes";

/// Name, label, unit and group of each metric, in display order.
const METRICS: [(&str, &str, Unit, &str); 62] = [
    ("up", "Serveur joignable", Unit::State, "Disponibilité"),
    ("system.uptime", "Allumé depuis", Unit::Duration, "Disponibilité"),
    (
        "system.reboot_required",
        "Redémarrage nécessaire",
        Unit::State,
        "Disponibilité",
    ),
    ("cpu.usage", "Processeur utilisé", Unit::Percent, "Processeur"),
    ("cpu.user", "Processeur, programmes", Unit::Percent, "Processeur"),
    ("cpu.system", "Processeur, noyau", Unit::Percent, "Processeur"),
    (
        "cpu.iowait",
        "Processeur, attente du disque",
        Unit::Percent,
        "Processeur",
    ),
    (
        "cpu.steal",
        "Processeur, pris par l'hyperviseur",
        Unit::Percent,
        "Processeur",
    ),
    ("cpu.core", "Cœur utilisé", Unit::Percent, "Processeur"),
    ("load.1", "Charge sur 1 min", Unit::Count, "Processeur"),
    ("load.5", "Charge sur 5 min", Unit::Count, "Processeur"),
    ("load.15", "Charge sur 15 min", Unit::Count, "Processeur"),
    ("load.per_core", "Charge par cœur, sur 5 min", Unit::Count, "Processeur"),
    (
        "pressure.cpu",
        "Temps passé à attendre le processeur",
        Unit::Percent,
        "Processeur",
    ),
    ("memory.used_percent", "Mémoire utilisée", Unit::Percent, "Mémoire"),
    ("memory.used", "Mémoire utilisée, en octets", Unit::Bytes, "Mémoire"),
    ("memory.available", "Mémoire disponible", Unit::Bytes, "Mémoire"),
    ("memory.cached", "Mémoire en cache", Unit::Bytes, "Mémoire"),
    ("memory.total", "Mémoire totale", Unit::Bytes, "Mémoire"),
    ("swap.used_percent", "Swap utilisé", Unit::Percent, "Mémoire"),
    ("swap.used", "Swap utilisé, en octets", Unit::Bytes, "Mémoire"),
    ("swap.total", "Swap total", Unit::Bytes, "Mémoire"),
    (
        "pressure.memory",
        "Temps passé à attendre la mémoire",
        Unit::Percent,
        "Mémoire",
    ),
    ("disk.used_percent", "Espace disque utilisé", Unit::Percent, "Disques"),
    ("disk.used", "Espace disque utilisé, en octets", Unit::Bytes, "Disques"),
    ("disk.free", "Espace disque libre", Unit::Bytes, "Disques"),
    ("disk.total", "Taille du disque", Unit::Bytes, "Disques"),
    ("disk.inodes_percent", "Inodes utilisés", Unit::Percent, "Disques"),
    ("io.read", "Lecture sur le disque", Unit::BytesPerSecond, "Disques"),
    ("io.write", "Écriture sur le disque", Unit::BytesPerSecond, "Disques"),
    ("io.reads", "Opérations de lecture", Unit::PerSecond, "Disques"),
    ("io.writes", "Opérations d'écriture", Unit::PerSecond, "Disques"),
    ("io.busy", "Disque occupé", Unit::Percent, "Disques"),
    (
        "pressure.io",
        "Temps passé à attendre les disques",
        Unit::Percent,
        "Disques",
    ),
    ("net.in", "Trafic entrant", Unit::BytesPerSecond, "Réseau"),
    ("net.out", "Trafic sortant", Unit::BytesPerSecond, "Réseau"),
    ("net.errors", "Erreurs réseau", Unit::PerSecond, "Réseau"),
    ("net.drops", "Paquets perdus", Unit::PerSecond, "Réseau"),
    ("tcp.established", "Connexions TCP ouvertes", Unit::Count, "Réseau"),
    ("tcp.time_wait", "Connexions TCP en fermeture", Unit::Count, "Réseau"),
    ("tcp.retransmits", "Retransmissions TCP", Unit::PerSecond, "Réseau"),
    ("process.total", "Processus et threads", Unit::Count, "Système"),
    ("process.running", "Processus actifs", Unit::Count, "Système"),
    ("process.blocked", "Processus bloqués", Unit::Count, "Système"),
    ("process.zombies", "Processus zombies", Unit::Count, "Système"),
    ("process.forks", "Processus créés", Unit::PerSecond, "Système"),
    (
        "system.context_switches",
        "Changements de contexte",
        Unit::PerSecond,
        "Système",
    ),
    ("system.open_files", "Fichiers ouverts", Unit::Count, "Système"),
    ("system.users", "Sessions ouvertes", Unit::Count, "Système"),
    ("system.temperature", "Température", Unit::Celsius, "Système"),
    ("system.clock_offset", "Décalage de l'horloge", Unit::Seconds, "Système"),
    ("services.failed", "Services en échec", Unit::Count, "Système"),
    ("updates.pending", "Mises à jour en attente", Unit::Count, "Système"),
    (
        "updates.security",
        "Correctifs de sécurité en attente",
        Unit::Count,
        "Système",
    ),
    ("docker.running", "Conteneurs en marche", Unit::Count, "Docker"),
    ("docker.stopped", "Conteneurs arrêtés", Unit::Count, "Docker"),
    (
        "docker.unhealthy",
        "Conteneurs en mauvaise santé",
        Unit::Count,
        "Docker",
    ),
    ("docker.cpu", "Processeur du conteneur", Unit::Percent, "Docker"),
    ("docker.memory", "Mémoire du conteneur", Unit::Bytes, "Docker"),
    ("probe.up", "Sonde joignable", Unit::State, "Sondes"),
    ("probe.latency", "Temps de réponse", Unit::Milliseconds, "Sondes"),
    (
        "probe.certificate_days",
        "Expiration du certificat",
        Unit::Days,
        "Sondes",
    ),
];

/// Readings too constant or too technical to be compared or watched on their own.
const NOT_COMPARABLE: [&str; 5] = ["memory.total", "swap.total", "disk.total", "system.uptime", "cpu.core"];

/// What a metric key means, in words.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MetricDescription {
    pub key: String,
    /// The key without its instance, for example "disk.used_percent".
    pub name: String,
    /// What was measured when there are several, for example "/data".
    pub instance: Option<String>,
    pub label: String,
    pub unit: Unit,
    pub group: String,
}

impl MetricDescription {
    pub fn full_label(&self) -> String {
        match &self.instance {
            Some(instance) => format!("{} ({instance})", self.label),
            None => self.label.clone(),
        }
    }
}

/// One group of metrics a person can pick from: name and label of each.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ChoiceGroup {
    pub label: String,
    /// Value and label, ready for the `ui.select` component.
    pub options: Vec<(String, String)>,
}

/// Names every metric the panel records.
///
/// A key is a name, followed by what was measured in brackets when a server has
/// several of them: "cpu.usage", "disk.used_percent[/data]", "net.in[eth0]".
#[derive(Clone, Debug, Default)]
pub struct MetricCatalog {
    custom_metrics: Vec<CustomMetric>,
}

impl MetricCatalog {
    pub async fn load() -> laravel::Result<Self> {
        let custom_metrics = CustomMetric::query().order_by(CustomMetric::name).get().await?;

        Ok(Self { custom_metrics })
    }

    /// Without the custom metrics of the servers that the account does not see.
    pub async fn of(rights: &Rights) -> laravel::Result<Self> {
        let custom_metrics = CustomMetric::query()
            .filter(rights.recorded_custom_metrics())
            .order_by(CustomMetric::name)
            .get()
            .await?;

        Ok(Self { custom_metrics })
    }

    pub fn describe(&self, key: &str) -> MetricDescription {
        let (name, instance) = split(key);

        if name == CUSTOM {
            let custom = self.custom_metrics.iter().find(|custom| custom.metric_key() == key);

            return MetricDescription {
                key: key.to_owned(),
                name: name.to_owned(),
                instance: None,
                label: custom.map_or_else(|| "Métrique supprimée".to_owned(), |custom| custom.name.clone()),
                unit: custom.map_or(Unit::Count, |custom| custom.unit),
                group: CUSTOM_GROUP.to_owned(),
            };
        }

        let (label, unit, group) = METRICS
            .iter()
            .find(|metric| metric.0 == name)
            .map_or((name, Unit::Count, "Autres"), |(_, label, unit, group)| {
                (*label, *unit, *group)
            });

        MetricDescription {
            key: key.to_owned(),
            name: name.to_owned(),
            instance: instance.map(str::to_owned),
            label: label.to_owned(),
            unit,
            group: group.to_owned(),
        }
    }

    /// Every metric the panel can record, without their instances.
    pub fn all(&self) -> Vec<MetricDescription> {
        let custom_keys = self.custom_metrics.iter().map(CustomMetric::metric_key);

        METRICS
            .iter()
            .map(|(name, ..)| (*name).to_owned())
            .chain(custom_keys)
            .map(|key| self.describe(&key))
            .collect()
    }

    /// Describe readings in the order of the catalog, unknown and custom ones last.
    pub fn describe_all<'a>(&self, keys: impl IntoIterator<Item = &'a String>) -> Vec<MetricDescription> {
        let mut descriptions: Vec<_> = keys.into_iter().map(|key| self.describe(key)).collect();

        descriptions.sort_by_cached_key(|metric| {
            let position = METRICS
                .iter()
                .position(|known| known.0 == metric.name)
                .unwrap_or(usize::MAX);

            (position, natural_key(metric.instance.as_ref().unwrap_or(&metric.label)))
        });

        descriptions
    }

    /// The metrics a person can pick to compare servers or to write an alert rule, by group.
    pub fn choices(&self, with_monitors: bool) -> Vec<ChoiceGroup> {
        let mut groups: Vec<ChoiceGroup> = Vec::new();

        for (name, label, _, group) in METRICS {
            if NOT_COMPARABLE.contains(&name) || (group == MONITOR_GROUP && !with_monitors) {
                continue;
            }

            let option = (name.to_owned(), label.to_owned());

            match groups.iter_mut().find(|existing| existing.label == group) {
                Some(existing) => existing.options.push(option),
                None => groups.push(ChoiceGroup {
                    label: group.to_owned(),
                    options: vec![option],
                }),
            }
        }

        if !self.custom_metrics.is_empty() {
            groups.push(ChoiceGroup {
                label: CUSTOM_GROUP.to_owned(),
                options: self
                    .custom_metrics
                    .iter()
                    .map(|custom| (custom.metric_key(), custom.name.clone()))
                    .collect(),
            });
        }

        groups
    }

    /// Every metric to pick from, with the unit that its thresholds are typed in.
    pub fn choices_with_units(&self) -> Vec<ChoiceGroup> {
        let mut groups = self.choices(true);

        for (name, label) in groups.iter_mut().flat_map(|group| &mut group.options) {
            label.push_str(&format!(" ({})", self.describe(name).unit.symbol()));
        }

        groups
    }

    pub fn is_choice(&self, name: &str, with_monitors: bool) -> bool {
        self.choices(with_monitors)
            .iter()
            .any(|group| group.options.iter().any(|(value, _)| value == name))
    }
}

/// Split "disk.used_percent[/data]" into its name and its instance.
pub fn split(key: &str) -> (&str, Option<&str>) {
    match key.split_once('[') {
        Some((name, instance)) => (name, Some(instance.strip_suffix(']').unwrap_or(instance))),
        None => (key, None),
    }
}

/// Whether a monitor measures it, rather than a server.
pub fn is_of_monitors(metric: &str) -> bool {
    metric.starts_with("probe.")
}

/// Whether a reading is one the given metric covers: the same key, or any instance of it.
pub fn covers(metric: &str, key: &str) -> bool {
    key.strip_prefix(metric)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('['))
}

/// Sorts "eth2" before "eth10".
fn natural_key(text: &str) -> Vec<(String, u64)> {
    let mut parts: Vec<(String, u64)> = vec![(String::new(), 0)];

    for character in text.to_lowercase().chars() {
        let last = parts.last_mut().expect("there is always a part");

        match character.to_digit(10) {
            Some(digit) => last.1 = last.1.saturating_mul(10).saturating_add(u64::from(digit)),
            None if last.1 > 0 => parts.push((character.to_string(), 0)),
            None => last.0.push(character),
        }
    }

    parts
}
