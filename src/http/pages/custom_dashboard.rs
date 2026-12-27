//! Reads what the panels of a dashboard show, all at once, then works each of them out.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Serialize;

use crate::models::{
    AlertOperator, Calculation, Combine, DashboardPanel, Monitor, PanelKind, PanelSettings, Server, ServerStatus,
};
use crate::monitoring::history::{self, History, Point};
use crate::monitoring::metric_catalog::{self, MetricCatalog};
use crate::monitoring::server_charts::MAX_LINES;
use crate::support::chart::{Chart, Series};
use crate::support::period::{Period, PeriodLabels};
use crate::support::problem_line::{ProblemLine, open_problems};
use crate::support::rights::Rights;
use crate::support::scope::{Scope, enumerate};
use crate::support::units::Unit;

const MAX_PROBLEMS: u64 = 50;
const MAX_BARS: usize = 50;

/// Servers are not read at the same second: a step this wide holds them all.
const SHARED_STEP_SECONDS: i64 = 300;

/// What there is to draw, whether the panel is saved or still in its form.
pub struct PanelDraft<'a> {
    pub kind: PanelKind,
    pub title: Option<&'a str>,
    pub settings: &'a PanelSettings,
}

impl<'a> From<&'a DashboardPanel> for PanelDraft<'a> {
    fn from(panel: &'a DashboardPanel) -> Self {
        Self {
            kind: panel.kind,
            title: panel.title.as_deref(),
            settings: &panel.settings,
        }
    }
}

/// A panel as `dashboards.partials.panel` shows it.
#[derive(Debug, Serialize)]
pub struct PanelView {
    pub kind: PanelKind,
    pub title: Option<String>,
    pub content: PanelContent,
}

/// See `dashboards.partials.content`.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum PanelContent {
    Chart {
        chart: Chart,
        thresholds: Vec<Threshold>,
        /// The lines left out, for want of distinguishable colors.
        hidden: usize,
        shows_legend: bool,
    },
    Figure {
        value: Option<f64>,
        unit: Unit,
        level: Option<Level>,
        caption: String,
        chart: Chart,
        /// How far along the scale it is, between 0 and 100.
        share: f64,
        ceiling: f64,
        thresholds: Vec<Threshold>,
    },
    Bars {
        rows: Vec<Bar>,
        unit: Unit,
    },
    Table {
        columns: Vec<String>,
        rows: Vec<TableRow>,
    },
    Servers {
        servers: Vec<ServerLine>,
    },
    Monitors {
        monitors: Vec<MonitorLine>,
    },
    Problems {
        problems: Vec<ProblemLine>,
    },
    Text {
        text: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Ok,
    Warn,
    Bad,
}

/// Where a threshold crosses the scale, between 0 at the bottom and 100 at the top.
#[derive(Debug, Serialize)]
pub struct Threshold {
    level: Level,
    position: f64,
}

#[derive(Debug, Serialize)]
pub struct Bar {
    label: String,
    origin: Origin,
    value: f64,
    share: f64,
    level: Option<Level>,
}

#[derive(Debug, Serialize)]
pub struct TableRow {
    name: String,
    origin: Origin,
    status: ServerStatus,
    cells: Vec<(Option<f64>, Unit)>,
}

#[derive(Debug, Serialize)]
pub struct ServerLine {
    id: i64,
    name: String,
    status: ServerStatus,
    cpu: Option<f64>,
    memory: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct MonitorLine {
    id: i64,
    name: String,
    status: ServerStatus,
    is_enabled: bool,
    latency: Option<f64>,
}

/// The server or the monitor that a figure comes from, for its link.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Origin {
    server_id: Option<i64>,
    monitor_id: Option<i64>,
}

/// One metric of one server or monitor over the period.
#[derive(Clone)]
struct Line {
    label: String,
    /// The disk, interface or container.
    instance: Option<String>,
    origin: Origin,
    points: Vec<Point>,
    /// None when it does not answer: its last value is not the current one.
    current: Option<f64>,
}

/// Everything the panels of a page need, read with as few queries as possible.
pub struct DashboardReader {
    catalog: MetricCatalog,
    servers: Vec<Server>,
    monitors: Vec<Monitor>,
    server_histories: HashMap<i64, History>,
    monitor_histories: HashMap<i64, History>,
    problems: Vec<(Option<i64>, ProblemLine)>,
    /// The choice at the top of the page.
    scope: Scope,
    period: Period,
}

impl DashboardReader {
    /// Only what the account may see, whoever made the dashboard.
    pub async fn read(
        rights: &Rights,
        panels: &[PanelDraft<'_>],
        scope: Scope,
        period: Period,
    ) -> laravel::Result<Self> {
        let servers = Server::query()
            .filter(rights.servers())
            .order_by(Server::name)
            .order_by(Server::id)
            .get()
            .await?;
        let monitors = Monitor::query()
            .filter(rights.monitors())
            .order_by(Monitor::name)
            .order_by(Monitor::id)
            .get()
            .await?;
        let mut reader = Self {
            catalog: MetricCatalog::of(rights).await?,
            servers,
            monitors,
            server_histories: HashMap::new(),
            monitor_histories: HashMap::new(),
            problems: Vec::new(),
            scope,
            period,
        };

        reader.read_histories(panels).await?;

        if panels.iter().any(|panel| panel.kind == PanelKind::Problems) {
            let problems = open_problems()
                .filter(rights.problems())
                .limit(MAX_PROBLEMS)
                .get()
                .await?;

            for problem in &problems {
                let server_id = problem
                    .server_id
                    .or_else(|| problem.monitor.as_ref().and_then(|monitor| monitor.server_id));

                reader.problems.push((server_id, ProblemLine::of(problem)?));
            }
        }

        Ok(reader)
    }

    async fn read_histories(&mut self, panels: &[PanelDraft<'_>]) -> laravel::Result<()> {
        let (mut server_ids, mut server_metrics) = (BTreeSet::new(), BTreeSet::new());
        let (mut monitor_ids, mut monitor_metrics) = (BTreeSet::new(), BTreeSet::new());

        for panel in panels.iter().filter(|panel| panel.kind.reads_metrics()) {
            for metric in &panel.settings.metrics {
                if metric_catalog::is_of_monitors(metric) {
                    monitor_ids.extend(self.monitors_of(panel.settings).map(|monitor| monitor.id));
                    monitor_metrics.insert(metric.as_str());
                } else {
                    server_ids.extend(self.servers_of(panel.settings).map(|server| server.id));
                    server_metrics.insert(metric.as_str());
                }
            }
        }

        // One window for all, so that every chart of the page has the same edges.
        let window = self.period.window(server_ids.len().max(monitor_ids.len()))?;

        if !server_ids.is_empty() {
            let servers: Vec<_> = self
                .servers
                .iter()
                .filter(|server| server_ids.contains(&server.id))
                .cloned()
                .collect();
            let metrics: Vec<_> = server_metrics.into_iter().collect();
            self.server_histories = History::read_servers(&servers, &metrics, window).await?;
        }

        if !monitor_ids.is_empty() {
            let monitors: Vec<_> = self
                .monitors
                .iter()
                .filter(|monitor| monitor_ids.contains(&monitor.id))
                .cloned()
                .collect();
            let metrics: Vec<_> = monitor_metrics.into_iter().collect();
            self.monitor_histories = History::read_monitors(&monitors, &metrics, window).await?;
        }

        Ok(())
    }

    pub fn labels(&self) -> PeriodLabels {
        self.period.labels()
    }

    pub fn draw(&self, panel: &PanelDraft<'_>) -> PanelView {
        let settings = panel.settings;
        let content = match panel.kind {
            PanelKind::Chart => self.chart(settings),
            PanelKind::Stat | PanelKind::Gauge => self.figure(settings),
            PanelKind::Bars => self.bars(settings),
            PanelKind::Table => self.table(settings),
            PanelKind::Servers => self.server_list(settings),
            PanelKind::Monitors => self.monitor_list(settings),
            PanelKind::Problems => self.problem_list(settings),
            PanelKind::Text => PanelContent::Text {
                text: settings.text.clone().unwrap_or_default(),
            },
        };

        PanelView {
            kind: panel.kind,
            title: panel
                .title
                .map(str::to_owned)
                .or_else(|| self.default_title(panel.kind, settings)),
            content,
        }
    }

    /// What it shows, and where when that never changes. A note has no title of its own.
    fn default_title(&self, kind: PanelKind, settings: &PanelSettings) -> Option<String> {
        let subject = match kind {
            PanelKind::Text => return None,
            PanelKind::Problems => "Problèmes en cours".to_owned(),
            _ if !kind.reads_metrics() => kind.label().to_owned(),
            _ => settings
                .metrics
                .iter()
                .map(|metric| self.catalog.describe(metric).label)
                .collect::<Vec<_>>()
                .join(", "),
        };
        let place = match (settings.monitor_id, fixed_scope(settings)) {
            (Some(id), _) => self
                .monitors
                .iter()
                .find(|monitor| monitor.id == id)
                .map(|monitor| monitor.name.clone()),
            (None, Some(scope)) => self.names_of(&scope),
            _ => None,
        };

        Some(match place {
            Some(place) => format!("{subject}, {place}"),
            None => subject,
        })
    }

    /// The servers it names, unless it also names whole groups.
    fn names_of(&self, scope: &Scope) -> Option<String> {
        if scope.is_everything() || !scope.server_group_ids().is_empty() {
            return None;
        }

        let names: Vec<_> = self
            .servers
            .iter()
            .filter(|server| scope.covers(Some(server.id), server.server_group_id))
            .map(|server| server.name.clone())
            .collect();

        if names.len() > 2 {
            Some(format!("{} serveurs", names.len()))
        } else {
            enumerate(&names, 2)
        }
    }

    fn scope_of(&self, settings: &PanelSettings) -> Scope {
        fixed_scope(settings).unwrap_or_else(|| self.scope.clone())
    }

    /// Those that have been connected once: the others have nothing to show yet.
    fn servers_of(&self, settings: &PanelSettings) -> impl Iterator<Item = &Server> {
        let scope = self.scope_of(settings);

        self.servers
            .iter()
            .filter(move |server| !server.is_pending() && scope.covers(Some(server.id), server.server_group_id))
    }

    fn monitors_of(&self, settings: &PanelSettings) -> impl Iterator<Item = &Monitor> {
        let scope = self.scope_of(settings);
        let only = settings.monitor_id;

        self.monitors.iter().filter(move |monitor| match only {
            Some(id) => monitor.id == id,
            None => scope.covers(monitor.server_id, self.group_of(monitor.server_id)),
        })
    }

    fn group_of(&self, server_id: Option<i64>) -> Option<i64> {
        self.servers
            .iter()
            .find(|server| Some(server.id) == server_id)?
            .server_group_id
    }

    /// A metric on each server or monitor of the panel, a line for each disk, interface or container.
    fn lines(&self, settings: &PanelSettings, metric: &str) -> Vec<Line> {
        if metric_catalog::is_of_monitors(metric) {
            return self
                .monitors_of(settings)
                .flat_map(|monitor| {
                    let is_answering = monitor.is_online() && monitor.is_enabled;
                    let origin = Origin {
                        monitor_id: Some(monitor.id),
                        ..Origin::default()
                    };
                    let history = self.monitor_histories.get(&monitor.id);

                    self.lines_of(settings, metric, &monitor.name, origin, history, |key| match key {
                        "probe.up" if monitor.is_enabled => state(monitor.status),
                        _ if is_answering => monitor.metric(key),
                        _ => None,
                    })
                })
                .collect();
        }

        self.servers_of(settings)
            .flat_map(|server| {
                let origin = Origin {
                    server_id: Some(server.id),
                    ..Origin::default()
                };
                let history = self.server_histories.get(&server.id);

                self.lines_of(settings, metric, &server.name, origin, history, |key| match key {
                    "up" => state(server.status),
                    _ if server.is_online() => server.metric(key),
                    _ => None,
                })
            })
            .collect()
    }

    fn lines_of(
        &self,
        settings: &PanelSettings,
        metric: &str,
        name: &str,
        origin: Origin,
        history: Option<&History>,
        current: impl Fn(&str) -> Option<f64>,
    ) -> Vec<Line> {
        let Some(history) = history else {
            return Vec::new();
        };

        history
            .keys_of(metric)
            .into_iter()
            .filter_map(|key| {
                let instance = metric_catalog::split(&key).1;

                if let (Some(instance), Some(wanted)) = (instance, &settings.instance)
                    && instance != wanted
                {
                    return None;
                }

                let mut points = history.series.get(&key)?.clone();
                let current = current(&key).filter(|_| self.period.is_live());

                // The line ends on the figure shown next to it.
                if let Some(value) = current
                    && points.last().is_none_or(|last| last.time < history.end)
                {
                    points.push(point_at(history.end, value));
                }

                Some(Line {
                    label: instance.map_or_else(|| name.to_owned(), |instance| format!("{name} {instance}")),
                    instance: instance.map(str::to_owned),
                    origin,
                    points,
                    current,
                })
            })
            .collect()
    }

    /// The edges of the charts, and how long without a value before a line is interrupted.
    fn edges(&self) -> (i64, i64, i64, i64) {
        self.server_histories
            .values()
            .chain(self.monitor_histories.values())
            .next()
            .map_or((0, 1, 0, SHARED_STEP_SECONDS), |history| {
                (history.start, history.end, history.gap_seconds, history.step)
            })
    }

    fn plot(&self, lines: &[Line], unit: Unit, ceiling: Option<f64>) -> Chart {
        let (start, end, gap_seconds, step) = self.edges();
        let series: Vec<_> = lines
            .iter()
            .filter_map(|line| {
                Some(Series {
                    label: line.label.clone(),
                    points: line.points.iter().map(|point| (point.time, point.average)).collect(),
                    summary: history::summarize(&line.points)?,
                })
            })
            .collect();
        let gap_seconds = gap_seconds.max(step.max(SHARED_STEP_SECONDS) * 5 / 2);

        Chart::new(&series, start, end, gap_seconds, unit, ceiling)
    }

    fn chart(&self, settings: &PanelSettings) -> PanelContent {
        let (_, _, _, step) = self.edges();
        let is_combined = settings.combine != Combine::Each;
        let has_several_metrics = settings.metrics.len() > 1;
        let mut lines: Vec<Line> = Vec::new();
        let mut shown = Shown::as_is(Unit::Count);

        for metric in &settings.metrics {
            let description = self.catalog.describe(metric);
            let mut of_metric = self.lines(settings, metric);
            let is_single_source = of_metric.windows(2).all(|pair| pair[0].origin == pair[1].origin);
            shown = if is_combined {
                Shown::combined(description.unit, settings.combine, of_metric.len())
            } else {
                Shown::as_is(description.unit)
            };

            if is_combined {
                of_metric = combine(&of_metric, settings.combine, step).into_iter().collect();
            }

            for line in &mut of_metric {
                line.scale(shown.factor);

                // The name of the metric when that is what tells the lines apart, with the server when both do.
                if has_several_metrics {
                    line.label = match (is_combined || is_single_source, &line.instance) {
                        (true, Some(instance)) => format!("{} {instance}", description.label),
                        (true, None) => description.label.clone(),
                        (false, _) => format!("{}, {}", line.label, lowercase_first(&description.label)),
                    };
                } else if is_combined {
                    line.label.clone_from(&description.label);
                }
            }

            lines.append(&mut of_metric);
        }

        let hidden = lines.len().saturating_sub(MAX_LINES);

        if hidden > 0 {
            lines.sort_by(|left, right| right.average().total_cmp(&left.average()));
            lines.truncate(MAX_LINES);
        }

        let ceiling = settings.maximum.or_else(|| (shown.unit == Unit::State).then_some(1.0));
        let chart = self.plot(&lines, shown.unit, ceiling);

        PanelContent::Chart {
            thresholds: thresholds(settings, chart.floor, chart.ceiling),
            hidden,
            shows_legend: !settings.hides_legend && !lines.is_empty(),
            chart,
        }
    }

    /// The single number of a stat or of a gauge.
    fn figure(&self, settings: &PanelSettings) -> PanelContent {
        let metric = settings.metrics.first().map_or("", String::as_str);
        let lines = self.lines(settings, metric);
        let (_, _, _, step) = self.edges();
        let shown = Shown::figure(
            self.catalog.describe(metric).unit,
            settings.combine,
            lines.len(),
            settings.calculation,
        );
        let caption = self.caption(settings, &lines);
        let mut line = combine(&lines, settings.combine, step);

        if let Some(line) = &mut line {
            line.scale(shown.factor);
        }

        let value = line.as_ref().and_then(|line| self.value(line, settings.calculation));
        let chart = self.plot(line.as_slice(), shown.unit, None);
        let ceiling = settings.maximum.unwrap_or(match shown.unit {
            Unit::Percent => 100.0,
            Unit::State => 1.0,
            _ => chart.ceiling,
        });

        PanelContent::Figure {
            level: value.and_then(|value| level(settings, value)),
            share: value.map_or(0.0, |value| share(value, ceiling)),
            value,
            unit: shown.unit,
            caption,
            chart,
            ceiling,
            thresholds: thresholds(settings, 0.0, ceiling),
        }
    }

    /// What the number is made of, in a few words.
    fn caption(&self, settings: &PanelSettings, lines: &[Line]) -> String {
        // A server that is down keeps its line, but has no part in the current value.
        let counted: Vec<_> = lines
            .iter()
            .filter(|line| lines.len() == 1 || self.value(line, settings.calculation).is_some())
            .collect();
        let sources: BTreeSet<_> = counted.iter().map(|line| line.origin).collect();
        let origin = match (counted.as_slice(), sources.len()) {
            ([], _) => return "Aucune mesure".to_owned(),
            ([line], _) => line.label.clone(),
            (lines, count) => {
                let what = match (count, lines[0].origin.monitor_id) {
                    (1, _) => format!("{} valeurs", lines.len()),
                    (_, Some(_)) => format!("{count} sondes"),
                    _ => format!("{count} serveurs"),
                };

                match settings.combine {
                    Combine::Each | Combine::Average => format!("Moyenne de {what}"),
                    Combine::Sum => format!("Somme de {what}"),
                    Combine::Highest => format!("Le plus élevé de {what}"),
                    Combine::Lowest => format!("Le plus bas de {what}"),
                }
            }
        };
        let during = self.labels().during;

        match settings.calculation {
            Calculation::Last => origin,
            Calculation::Average => format!("{origin}, moyenne {during}"),
            Calculation::Highest => format!("{origin}, maximum {during}"),
            Calculation::Lowest => format!("{origin}, minimum {during}"),
        }
    }

    fn value(&self, line: &Line, calculation: Calculation) -> Option<f64> {
        if calculation == Calculation::Last && self.period.is_live() {
            return line.current;
        }

        let summary = history::summarize(&line.points)?;

        Some(match calculation {
            Calculation::Last => summary.last,
            Calculation::Average => summary.average,
            Calculation::Highest => summary.highest,
            Calculation::Lowest => summary.lowest,
        })
    }

    /// One bar per server, disk or interface, the worst first.
    fn bars(&self, settings: &PanelSettings) -> PanelContent {
        let metric = settings.metrics.first().map_or("", String::as_str);
        let shown = Shown::figure(
            self.catalog.describe(metric).unit,
            Combine::Each,
            1,
            settings.calculation,
        );
        let mut rows: Vec<_> = self
            .lines(settings, metric)
            .into_iter()
            .filter_map(|line| Some((self.value(&line, settings.calculation)? * shown.factor, line)))
            .collect();

        rows.sort_by(|(left, _), (right, _)| match settings.worse {
            Some(AlertOperator::Below) => left.total_cmp(right),
            _ => right.total_cmp(left),
        });

        let highest = rows.iter().map(|(value, _)| *value).fold(0.0, f64::max);
        let ceiling = settings.maximum.unwrap_or(match shown.unit {
            Unit::Percent => 100.0,
            Unit::State => 1.0,
            _ => highest,
        });

        PanelContent::Bars {
            rows: rows
                .into_iter()
                .take(MAX_BARS)
                .map(|(value, line)| Bar {
                    label: line.label,
                    origin: line.origin,
                    value,
                    share: share(value, ceiling),
                    level: level(settings, value),
                })
                .collect(),
            unit: shown.unit,
        }
    }

    /// A row per server, a column per metric: the highest value of the disks or of the interfaces it has.
    fn table(&self, settings: &PanelSettings) -> PanelContent {
        let columns: Vec<_> = settings
            .metrics
            .iter()
            .map(|metric| self.catalog.describe(metric))
            .collect();
        let lines: Vec<_> = settings
            .metrics
            .iter()
            .map(|metric| self.lines(settings, metric))
            .collect();
        let is_of_monitors = settings
            .metrics
            .first()
            .is_some_and(|metric| metric_catalog::is_of_monitors(metric));
        let sources: Vec<(String, Origin, ServerStatus)> = if is_of_monitors {
            self.monitors_of(settings)
                .map(|monitor| {
                    let origin = Origin {
                        monitor_id: Some(monitor.id),
                        ..Origin::default()
                    };

                    (monitor.name.clone(), origin, monitor.status)
                })
                .collect()
        } else {
            self.servers_of(settings)
                .map(|server| {
                    let origin = Origin {
                        server_id: Some(server.id),
                        ..Origin::default()
                    };

                    (server.name.clone(), origin, server.status)
                })
                .collect()
        };

        let rows = sources
            .into_iter()
            .map(|(name, origin, status)| TableRow {
                name,
                origin,
                status,
                cells: columns
                    .iter()
                    .zip(&lines)
                    .map(|(column, lines)| {
                        let shown = Shown::figure(column.unit, Combine::Each, 1, settings.calculation);
                        let values: Vec<_> = lines
                            .iter()
                            .filter(|line| line.origin == origin)
                            .filter_map(|line| self.value(line, settings.calculation))
                            .collect();

                        (
                            Combine::Highest.of(&values).map(|value| value * shown.factor),
                            shown.unit,
                        )
                    })
                    .collect(),
            })
            .collect();

        PanelContent::Table {
            columns: columns.into_iter().map(|column| column.label).collect(),
            rows,
        }
    }

    /// Those that need attention first.
    fn server_list(&self, settings: &PanelSettings) -> PanelContent {
        let scope = self.scope_of(settings);
        let mut servers: Vec<_> = self
            .servers
            .iter()
            .filter(|server| scope.covers(Some(server.id), server.server_group_id))
            .map(|server| ServerLine {
                id: server.id,
                name: server.name.clone(),
                status: server.status,
                cpu: server.metric("cpu.usage"),
                memory: server.metric("memory.used_percent"),
            })
            .collect();
        servers.sort_by(|left, right| by_urgency(left.status, right.status));

        PanelContent::Servers { servers }
    }

    fn monitor_list(&self, settings: &PanelSettings) -> PanelContent {
        let mut monitors: Vec<_> = self
            .monitors_of(settings)
            .map(|monitor| MonitorLine {
                id: monitor.id,
                name: monitor.name.clone(),
                status: monitor.status,
                is_enabled: monitor.is_enabled,
                latency: monitor.metric("probe.latency").filter(|_| monitor.is_online()),
            })
            .collect();
        monitors.sort_by(|left, right| by_urgency(left.status, right.status));

        PanelContent::Monitors { monitors }
    }

    fn problem_list(&self, settings: &PanelSettings) -> PanelContent {
        let scope = self.scope_of(settings);

        PanelContent::Problems {
            problems: self
                .problems
                .iter()
                .filter(|(server_id, _)| scope.covers(*server_id, self.group_of(*server_id)))
                .map(|(_, problem)| problem.clone())
                .collect(),
        }
    }
}

impl Line {
    fn scale(&mut self, factor: f64) {
        self.current = self.current.map(|value| value * factor);

        for point in &mut self.points {
            point.average *= factor;
            point.lowest *= factor;
            point.highest *= factor;
        }
    }

    fn average(&self) -> f64 {
        history::summarize(&self.points).map_or(0.0, |summary| summary.average)
    }
}

/// How a metric is written once it was summed up. "Yes or no" becomes a share, or a count.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Shown {
    unit: Unit,
    factor: f64,
}

impl Shown {
    fn as_is(unit: Unit) -> Self {
        Self { unit, factor: 1.0 }
    }

    fn combined(unit: Unit, combine: Combine, count: usize) -> Self {
        match (unit, combine) {
            (Unit::State, Combine::Sum) => Self::as_is(Unit::Count),
            (Unit::State, Combine::Average | Combine::Each) if count > 1 => Self {
                unit: Unit::Percent,
                factor: 100.0,
            },
            _ => Self::as_is(unit),
        }
    }

    fn figure(unit: Unit, combine: Combine, count: usize, calculation: Calculation) -> Self {
        match (unit, combine, calculation) {
            (Unit::State, Combine::Sum, _) => Self::as_is(Unit::Count),
            (Unit::State, _, Calculation::Average) => Self {
                unit: Unit::Percent,
                factor: 100.0,
            },
            _ => Self::combined(unit, combine, count),
        }
    }
}

/// The scope that the panel keeps whatever is chosen at the top of the page.
fn fixed_scope(settings: &PanelSettings) -> Option<Scope> {
    settings.scope.as_deref().and_then(Scope::parse)
}

fn state(status: ServerStatus) -> Option<f64> {
    match status {
        ServerStatus::Online => Some(1.0),
        ServerStatus::Offline => Some(0.0),
        ServerStatus::Pending => None,
    }
}

fn by_urgency(left: ServerStatus, right: ServerStatus) -> Ordering {
    let rank = |status| match status {
        ServerStatus::Offline => 0,
        ServerStatus::Online => 1,
        ServerStatus::Pending => 2,
    };

    rank(left).cmp(&rank(right))
}

/// Several lines as one. A line that is alone keeps its details.
fn combine(lines: &[Line], how: Combine, step: i64) -> Option<Line> {
    let [first, others @ ..] = lines else {
        return None;
    };

    if others.is_empty() {
        return Some(first.clone());
    }

    let step = step.max(SHARED_STEP_SECONDS);
    // The average of each line at each step, then what they make together.
    let mut moments: BTreeMap<i64, BTreeMap<usize, (f64, f64)>> = BTreeMap::new();

    for (index, line) in lines.iter().enumerate() {
        for point in &line.points {
            let (total, count) = moments
                .entry(point.time.div_euclid(step))
                .or_default()
                .entry(index)
                .or_default();

            *total += point.average;
            *count += 1.0;
        }
    }

    let mut moments: Vec<_> = moments.into_iter().collect();

    // The steps at both ends are cut short: those that miss a line there would draw a drop that never was.
    if moments.len() > 2 {
        if moments[0].1.len() < moments[1].1.len() {
            moments.remove(0);
        }

        if moments[moments.len() - 1].1.len() < moments[moments.len() - 2].1.len() {
            moments.pop();
        }
    }

    let points = moments
        .into_iter()
        .filter_map(|(moment, averages)| {
            let values: Vec<_> = averages.values().map(|(total, count)| total / count).collect();

            Some(point_at(moment * step + step / 2, how.of(&values)?))
        })
        .collect();
    let current: Vec<_> = lines.iter().filter_map(|line| line.current).collect();

    Some(Line {
        label: String::new(),
        instance: None,
        origin: Origin::default(),
        points,
        current: how.of(&current),
    })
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

/// None when the panel has no threshold: there is nothing to judge.
fn level(settings: &PanelSettings, value: f64) -> Option<Level> {
    if settings.warn_at.is_none() && settings.bad_at.is_none() {
        return None;
    }

    let has_reached = |threshold: Option<f64>| {
        threshold.is_some_and(|threshold| match settings.worse {
            Some(AlertOperator::Below) => value <= threshold,
            _ => value >= threshold,
        })
    };

    Some(if has_reached(settings.bad_at) {
        Level::Bad
    } else if has_reached(settings.warn_at) {
        Level::Warn
    } else {
        Level::Ok
    })
}

/// Those that the scale can show.
fn thresholds(settings: &PanelSettings, floor: f64, ceiling: f64) -> Vec<Threshold> {
    [(Level::Warn, settings.warn_at), (Level::Bad, settings.bad_at)]
        .into_iter()
        .filter_map(|(level, threshold)| {
            let position = (threshold? - floor) / (ceiling - floor) * 100.0;

            (0.0..=100.0)
                .contains(&position)
                .then_some(Threshold { level, position })
        })
        .collect()
}

fn share(value: f64, ceiling: f64) -> f64 {
    if ceiling <= 0.0 {
        return 0.0;
    }

    (value / ceiling * 100.0).clamp(0.0, 100.0)
}

fn lowercase_first(text: &str) -> String {
    let mut characters = text.chars();

    characters
        .next()
        .map(|first| first.to_lowercase().chain(characters).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(points: &[(i64, f64)], current: Option<f64>) -> Line {
        Line {
            label: "web-1".to_owned(),
            instance: None,
            origin: Origin::default(),
            points: points.iter().map(|(time, value)| point_at(*time, *value)).collect(),
            current,
        }
    }

    fn values(line: &Line) -> Vec<f64> {
        line.points.iter().map(|point| point.average).collect()
    }

    #[test]
    fn servers_read_at_different_seconds_add_up() {
        let lines = [
            line(&[(10, 1.0), (70, 3.0), (310, 4.0), (610, 6.0)], Some(6.0)),
            line(&[(45, 10.0), (340, 20.0), (655, 30.0)], Some(30.0)),
        ];

        let sum = combine(&lines, Combine::Sum, 60).unwrap();
        assert_eq!(values(&sum), [12.0, 24.0, 36.0]);
        assert_eq!(sum.current, Some(36.0));

        let highest = combine(&lines, Combine::Highest, 60).unwrap();
        assert_eq!(values(&highest), [10.0, 20.0, 30.0]);
    }

    #[test]
    fn a_step_cut_short_does_not_draw_a_drop() {
        let lines = [
            line(&[(290, 5.0), (310, 5.0), (610, 5.0), (910, 5.0)], None),
            line(&[(320, 5.0), (620, 5.0)], None),
        ];

        assert_eq!(values(&combine(&lines, Combine::Sum, 60).unwrap()), [10.0, 10.0]);
    }

    #[test]
    fn a_value_is_judged_on_the_side_where_things_get_worse() {
        let mut settings = PanelSettings::default();
        assert_eq!(level(&settings, 95.0), None);

        settings.warn_at = Some(80.0);
        settings.bad_at = Some(90.0);
        assert_eq!(level(&settings, 79.0), Some(Level::Ok));
        assert_eq!(level(&settings, 80.0), Some(Level::Warn));
        assert_eq!(level(&settings, 95.0), Some(Level::Bad));

        settings.worse = Some(AlertOperator::Below);
        settings.warn_at = Some(30.0);
        settings.bad_at = Some(10.0);
        assert_eq!(level(&settings, 50.0), Some(Level::Ok));
        assert_eq!(level(&settings, 30.0), Some(Level::Warn));
        assert_eq!(level(&settings, 5.0), Some(Level::Bad));
    }

    #[test]
    fn yes_or_no_becomes_a_share_or_a_count() {
        let share = Shown {
            unit: Unit::Percent,
            factor: 100.0,
        };

        assert_eq!(
            Shown::figure(Unit::State, Combine::Average, 1, Calculation::Last),
            Shown::as_is(Unit::State)
        );
        assert_eq!(
            Shown::figure(Unit::State, Combine::Average, 3, Calculation::Last),
            share
        );
        assert_eq!(
            Shown::figure(Unit::State, Combine::Lowest, 1, Calculation::Average),
            share
        );
        assert_eq!(
            Shown::figure(Unit::State, Combine::Sum, 3, Calculation::Last),
            Shown::as_is(Unit::Count)
        );
    }
}
