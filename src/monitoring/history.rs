use std::collections::{BTreeMap, HashMap};

use laravel::db::Condition;
use laravel::prelude::*;
use laravel::stream::TryStreamExt;
use laravel::time::Timestamp;

use crate::models::{MetricSample, Monitor, Resolution, Server, Source};
use crate::monitoring::metric_catalog;
use crate::support::chart::{Chart, Series, Summary};
use crate::support::time_range::TimeRange;
use crate::support::units::Unit;

/// More points than this would not be visible on a chart.
pub const MAX_POINTS: i64 = 240;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Point {
    pub time: i64,
    pub average: f64,
    pub lowest: f64,
    pub highest: f64,
    pub count: u64,
}

/// The part of the past to read, and how finely.
#[derive(Clone, Copy, Debug)]
pub struct Window {
    pub from: Timestamp,
    pub to: Timestamp,
    pub resolution: Resolution,
    /// The seconds that each point stands for.
    pub step: i64,
}

impl Window {
    /// The period that ends now.
    pub fn until_now(range: TimeRange, resolution: Resolution) -> Self {
        let samples = range.seconds() / resolution.seconds();
        let samples_per_point = (samples + MAX_POINTS - 1) / MAX_POINTS;

        let now = laravel::now().timestamp();

        Self {
            from: now - range.seconds().seconds(),
            to: now,
            resolution,
            step: resolution.seconds() * samples_per_point,
        }
    }

    /// Any period, read from the lightest samples that give this many points and are still kept that far back.
    pub fn between(from: Timestamp, to: Timestamp, points: i64) -> laravel::Result<Self> {
        let now = laravel::now().timestamp().as_second();
        let oldest = |resolution: Resolution| now - resolution.retention_days() * 86_400;
        // Nothing is kept further back, and dates without limits would overflow.
        let start = from.as_second().max(oldest(Resolution::Day));
        let end = to.as_second().max(start);
        let wanted_step = (end - start) / points;

        let mut kept = Resolution::ALL
            .into_iter()
            .filter(|resolution| start >= oldest(*resolution));
        let finest = kept.next().unwrap_or(Resolution::Day);
        let resolution = kept
            .take_while(|resolution| resolution.seconds() <= wanted_step)
            .last()
            .unwrap_or(finest);

        // A summary is dated from the start of its period: the one that `from` falls in counts too.
        let start = start.div_euclid(resolution.seconds()) * resolution.seconds();
        let mut step = resolution.seconds();

        while end.div_euclid(step) - start.div_euclid(step) >= points {
            step += resolution.seconds();
        }

        Ok(Self {
            from: Timestamp::from_second(start)?,
            to,
            resolution,
            step,
        })
    }

    /// How long without a value before a line is interrupted.
    pub fn gap_seconds(&self) -> i64 {
        (self.step * 5 / 2).max(300)
    }

    fn has_sample(&self) -> Condition {
        MetricSample::at_resolution(self.resolution)
            & MetricSample::recorded_at.ge(self.from)
            & MetricSample::recorded_at.le(self.to)
    }
}

/// What a server or a monitor measured over a period, ready to be drawn or summed up.
#[derive(Clone, Debug)]
pub struct History {
    pub series: BTreeMap<String, Vec<Point>>,
    /// The Unix time of the left edge of the charts.
    pub start: i64,
    /// The Unix time of the right edge of the charts.
    pub end: i64,
    /// How long without a value before a line is interrupted.
    pub gap_seconds: i64,
    /// The seconds that each point stands for.
    pub step: i64,
}

impl History {
    /// The most detailed resolution for the period when None.
    pub async fn of(source: Source<'_>, range: TimeRange, resolution: Option<Resolution>) -> laravel::Result<Self> {
        let resolution = resolution.unwrap_or_else(|| range.resolution());

        Self::read(source, Window::until_now(range, resolution)).await
    }

    pub async fn read(source: Source<'_>, window: Window) -> laravel::Result<Self> {
        let mut merger = Merger::new(window);
        let mut samples = MetricSample::query()
            .filter(source.has_sample())
            .filter(window.has_sample())
            .cursor();

        while let Some(sample) = samples.try_next().await? {
            merger.add(&sample, |_| true);
        }

        Ok(merger.finish())
    }

    /// The history of some metrics on several servers, by server id, read with a single query.
    pub async fn of_servers(
        servers: &[Server],
        metrics: &[&str],
        range: TimeRange,
        resolution: Resolution,
    ) -> laravel::Result<HashMap<i64, Self>> {
        Self::read_servers(servers, metrics, Window::until_now(range, resolution)).await
    }

    pub async fn read_servers(
        servers: &[Server],
        metrics: &[&str],
        window: Window,
    ) -> laravel::Result<HashMap<i64, Self>> {
        let ids: Vec<_> = servers.iter().map(|server| server.id).collect();

        Self::read_each(
            &ids,
            MetricSample::server_id.is_in(ids.clone()),
            metrics,
            window,
            |sample| sample.server_id,
        )
        .await
    }

    pub async fn read_monitors(
        monitors: &[Monitor],
        metrics: &[&str],
        window: Window,
    ) -> laravel::Result<HashMap<i64, Self>> {
        let ids: Vec<_> = monitors.iter().map(|monitor| monitor.id).collect();

        Self::read_each(
            &ids,
            MetricSample::monitor_id.is_in(ids.clone()),
            metrics,
            window,
            |sample| sample.monitor_id,
        )
        .await
    }

    async fn read_each(
        ids: &[i64],
        has_sample: Condition,
        metrics: &[&str],
        window: Window,
        id_of: impl Fn(&MetricSample) -> Option<i64>,
    ) -> laravel::Result<HashMap<i64, Self>> {
        let mut mergers: HashMap<i64, Merger> = ids.iter().map(|id| (*id, Merger::new(window))).collect();
        let mut samples = MetricSample::query()
            .filter(has_sample)
            .filter(window.has_sample())
            .cursor();

        while let Some(sample) = samples.try_next().await? {
            if let Some(merger) = id_of(&sample).and_then(|id| mergers.get_mut(&id)) {
                merger.add(&sample, |key| {
                    metrics.iter().any(|metric| metric_catalog::covers(metric, key))
                });
            }
        }

        Ok(mergers.into_iter().map(|(id, merger)| (id, merger.finish())).collect())
    }

    /// The history of the last hour from samples that are already loaded, at the minute resolution, oldest first.
    pub fn of_last_hour(samples: &[MetricSample]) -> Self {
        let mut merger = Merger::new(Window::until_now(TimeRange::Hour, Resolution::Minute));

        for sample in samples {
            merger.add(sample, |_| true);
        }

        merger.finish()
    }

    /// The keys of a metric: itself, or each of its instances.
    pub fn keys_of(&self, metric: &str) -> Vec<String> {
        self.series
            .keys()
            .filter(|key| metric_catalog::covers(metric, key))
            .cloned()
            .collect()
    }

    pub fn summary(&self, key: &str) -> Option<Summary> {
        summarize(self.series.get(key)?)
    }

    /// Draw some of the metrics together. `lines` holds the key and the label of each.
    pub fn chart(&self, lines: &[(&str, &str)], unit: Unit, ceiling: Option<f64>) -> Chart {
        let lines: Vec<_> = lines
            .iter()
            .map(|(key, label)| ((*label).to_owned(), self, (*key).to_owned()))
            .collect();

        Self::compare(&lines, unit, ceiling)
    }

    /// Draw metrics that come from several histories of the same period: label, history and key of each line.
    pub fn compare(lines: &[(String, &History, String)], unit: Unit, ceiling: Option<f64>) -> Chart {
        let series: Vec<_> = lines
            .iter()
            .filter_map(|(label, history, key)| {
                Some(Series {
                    label: label.clone(),
                    points: history
                        .series
                        .get(key)?
                        .iter()
                        .map(|point| (point.time, point.average))
                        .collect(),
                    summary: history.summary(key)?,
                })
            })
            .collect();
        let (start, end, gap_seconds) = lines.first().map_or((0, 1, 0), |(_, history, _)| {
            (history.start, history.end, history.gap_seconds)
        });

        Chart::new(&series, start, end, gap_seconds, unit, ceiling)
    }
}

/// None when there is no point.
pub fn summarize(points: &[Point]) -> Option<Summary> {
    let last = points.last()?.average;
    let count: u64 = points.iter().map(|point| point.count).sum();
    let total: f64 = points.iter().map(|point| point.average * point.count as f64).sum();

    Some(Summary {
        lowest: points.iter().map(|point| point.lowest).fold(f64::INFINITY, f64::min),
        average: total / count as f64,
        highest: points
            .iter()
            .map(|point| point.highest)
            .fold(f64::NEG_INFINITY, f64::max),
        last,
    })
}

/// The samples of the last hour, oldest first, for the small charts.
pub async fn recent_samples(source: Source<'_>) -> laravel::Result<Vec<MetricSample>> {
    recent_samples_where(source.has_sample()).await
}

/// `recent_samples` of several servers with a single query, by server id. Servers without any are missing.
pub async fn recent_samples_by_server(server_ids: &[i64]) -> laravel::Result<HashMap<i64, Vec<MetricSample>>> {
    let samples = recent_samples_where(MetricSample::server_id.is_in(server_ids)).await?;

    Ok(group_by(samples, |sample| sample.server_id))
}

/// `recent_samples` of several monitors with a single query, by monitor id. Monitors without any are missing.
pub async fn recent_samples_by_monitor(monitor_ids: &[i64]) -> laravel::Result<HashMap<i64, Vec<MetricSample>>> {
    let samples = recent_samples_where(MetricSample::monitor_id.is_in(monitor_ids)).await?;

    Ok(group_by(samples, |sample| sample.monitor_id))
}

async fn recent_samples_where(condition: Condition) -> laravel::Result<Vec<MetricSample>> {
    MetricSample::query()
        .filter(condition)
        .filter(is_within(TimeRange::Hour, Resolution::Minute))
        .order_by(MetricSample::recorded_at)
        .get()
        .await
}

fn group_by(samples: Vec<MetricSample>, id: impl Fn(&MetricSample) -> Option<i64>) -> HashMap<i64, Vec<MetricSample>> {
    let mut groups: HashMap<i64, Vec<MetricSample>> = HashMap::new();

    for sample in samples {
        if let Some(id) = id(&sample) {
            groups.entry(id).or_default().push(sample);
        }
    }

    groups
}

/// The samples of a resolution that were recorded during the period that ends now.
pub fn is_within(range: TimeRange, resolution: Resolution) -> Condition {
    let start = laravel::now().timestamp() - range.seconds().seconds();

    MetricSample::at_resolution(resolution) & MetricSample::recorded_at.ge(start)
}

/// Merges neighbouring samples so that no line has more points than a chart can show.
struct Merger {
    window: Window,
    series: BTreeMap<String, BTreeMap<i64, Bucket>>,
}

/// The sums of the values that end up in the same point.
struct Bucket {
    times: i64,
    values: f64,
    lowest: f64,
    highest: f64,
    count: u64,
}

impl Merger {
    fn new(window: Window) -> Self {
        Self {
            window,
            series: BTreeMap::new(),
        }
    }

    fn add(&mut self, sample: &MetricSample, is_wanted: impl Fn(&str) -> bool) {
        let time = sample.recorded_at.as_second();

        for (key, reading) in sample.readings.iter().filter(|(key, _)| is_wanted(key)) {
            let (lowest, average, highest, count) = reading.summary();
            let bucket = self
                .series
                .entry(key.clone())
                .or_default()
                .entry(time.div_euclid(self.window.step))
                .or_insert(Bucket {
                    times: 0,
                    values: 0.0,
                    lowest,
                    highest,
                    count: 0,
                });

            bucket.times += time * count as i64;
            bucket.values += average * count as f64;
            bucket.lowest = bucket.lowest.min(lowest);
            bucket.highest = bucket.highest.max(highest);
            bucket.count += count;
        }
    }

    fn finish(self) -> History {
        let series = self
            .series
            .into_iter()
            .map(|(key, buckets)| (key, buckets.into_values().map(Point::from).collect()))
            .collect();

        History {
            series,
            start: self.window.from.as_second(),
            end: self.window.to.as_second(),
            gap_seconds: self.window.gap_seconds(),
            step: self.window.step,
        }
    }
}

impl From<Bucket> for Point {
    fn from(bucket: Bucket) -> Self {
        Self {
            time: bucket.times / bucket.count as i64,
            average: bucket.values / bucket.count as f64,
            lowest: bucket.lowest,
            highest: bucket.highest,
            count: bucket.count,
        }
    }
}
