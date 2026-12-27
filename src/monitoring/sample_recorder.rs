//! Writes readings to the history: as they are for a few days, and merged into
//! quarter-hour, hour and day summaries that are kept for much longer.

use std::collections::BTreeMap;

use laravel::db;
use laravel::model::{create, update};
use laravel::time::Timestamp;

use crate::models::{MetricSample, Monitor, Reading, Readings, Resolution, Server, Source};

const ATTEMPTS: u32 = 3;

/// Recording the same moment twice changes nothing: the summaries count each reading once.
pub async fn record(source: Source<'_>, readings: &Readings, at: Timestamp) -> laravel::Result<()> {
    // JSON has no infinity: a value like that would make the whole sample unreadable.
    let values: BTreeMap<String, Reading> = readings
        .iter()
        .filter(|(_, value)| value.is_finite())
        .map(|(key, value)| (key.clone(), Reading::Value(*value)))
        .collect();

    db::transaction_with_attempts(ATTEMPTS, async |_| {
        lock(source).await?;

        if find(source, Resolution::Minute, at).await?.is_some() {
            return Ok(());
        }

        store(source, Resolution::Minute, at, &values).await?;

        for resolution in Resolution::SUMMARIES {
            summarize(source, resolution, at, &values).await?;
        }

        Ok(())
    })
    .await
}

/// Two readings of the same source, such as the one of the minute and one asked for by a person, would
/// otherwise start from the same summaries and one of them would be lost.
async fn lock(source: Source<'_>) -> laravel::Result<()> {
    if let Some(id) = source.server_id() {
        Server::query()
            .filter(Server::id.eq(id))
            .lock_for_update()
            .first()
            .await?;
    }

    if let Some(id) = source.monitor_id() {
        Monitor::query()
            .filter(Monitor::id.eq(id))
            .lock_for_update()
            .first()
            .await?;
    }

    Ok(())
}

async fn summarize(
    source: Source<'_>,
    resolution: Resolution,
    at: Timestamp,
    values: &BTreeMap<String, Reading>,
) -> laravel::Result<()> {
    let seconds = resolution.seconds();
    let period_start = Timestamp::from_second(at.as_second().div_euclid(seconds) * seconds)?;
    let existing = find(source, resolution, period_start).await?;
    let mut summaries = existing
        .as_ref()
        .map(|sample| sample.readings.0.clone())
        .unwrap_or_default();

    for (key, value) in values {
        let merged = merge(summaries.get(key).copied(), *value);

        summaries.insert(key.clone(), merged);
    }

    let Some(mut sample) = existing else {
        return store(source, resolution, period_start, &summaries).await;
    };

    update!(sample { readings: summaries }).await
}

async fn find(source: Source<'_>, resolution: Resolution, at: Timestamp) -> laravel::Result<Option<MetricSample>> {
    MetricSample::query()
        .filter(source.has_sample() & MetricSample::at_resolution(resolution))
        .filter(MetricSample::recorded_at.eq(at))
        .first()
        .await
}

async fn store(
    source: Source<'_>,
    resolution: Resolution,
    at: Timestamp,
    readings: &BTreeMap<String, Reading>,
) -> laravel::Result<()> {
    create!(MetricSample {
        server_id: source.server_id(),
        monitor_id: source.monitor_id(),
        resolution: resolution.seconds(),
        recorded_at: at,
        readings,
    })
    .await?;

    Ok(())
}

fn merge(summary: Option<Reading>, value: Reading) -> Reading {
    let (value, ..) = value.summary();
    let Some(summary) = summary else {
        return Reading::Summary(value, value, value, 1);
    };

    let (lowest, average, highest, count) = summary.summary();
    let count = count.saturating_add(1);
    let average = average + value / count as f64 - average / count as f64;

    Reading::Summary(lowest.min(value), rounded(average), highest.max(value), count)
}

/// Precise enough for the average of a whole day not to stick to its first values.
fn rounded(average: f64) -> f64 {
    const PRECISION: f64 = 1_000_000.0;

    let rounded = (average * PRECISION).round() / PRECISION;

    if rounded.is_finite() { rounded } else { average }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_average_follows_every_value_of_a_day() {
        let day = (0..1440).fold(None, |summary, minute| {
            let value = if minute < 720 { 5_000.0 } else { 5_400.0 };

            Some(merge(summary, Reading::Value(value)))
        });

        let Some(Reading::Summary(lowest, average, highest, count)) = day else {
            panic!("a summary was expected");
        };

        assert_eq!((lowest, highest, count), (5_000.0, 5_400.0, 1440));
        assert!((average - 5_200.0).abs() < 0.01, "{average}");
    }

    #[test]
    fn extreme_values_stay_finite() {
        let summary = merge(Some(merge(None, Reading::Value(f64::MAX))), Reading::Value(f64::MIN));
        let (lowest, average, highest, _) = summary.summary();

        assert!(lowest.is_finite() && average.is_finite() && highest.is_finite());
    }
}
