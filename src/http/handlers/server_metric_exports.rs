use std::collections::BTreeSet;

use laravel::db::Condition;
use laravel::http::Download;
use laravel::prelude::*;
use laravel::stream::{self, StreamExt, TryStreamExt};

use crate::models::{MetricSample, Server};
use crate::monitoring::history::is_within;
use crate::support::time_range::TimeRange;

#[laravel::query]
pub struct Export {
    range: Option<TimeRange>,
}

/// Download everything recorded over a period as CSV: one row per sample, one column per metric.
pub async fn show(server: Server, Query(export): Query<Export>) -> laravel::Result<Download> {
    let range = export.range.unwrap_or(TimeRange::Hour);
    let samples = MetricSample::server_id.eq(server.id) & is_within(range, range.resolution());
    let keys = keys_of(samples.clone()).await?;

    let header = line("recorded_at".to_owned(), keys.iter().map(|key| text_cell(key)));
    let rows = MetricSample::query()
        .filter(samples)
        .order_by(MetricSample::recorded_at)
        .cursor()
        .map(move |sample| sample.map(|sample| row(&sample, &keys)));
    let name = format!("{}-{}.csv", server.name.ascii().slug(), range.as_str());

    Ok(Download::try_stream(name, stream::iter([Ok(header)]).chain(rows)).content_type("text/csv; charset=UTF-8"))
}

/// Every metric found in the samples. They are read twice, so that a long period never sits in memory.
async fn keys_of(samples: Condition) -> laravel::Result<Vec<String>> {
    let mut keys = BTreeSet::new();
    let mut samples = MetricSample::query().filter(samples).cursor();

    while let Some(sample) = samples.try_next().await? {
        for key in sample.readings.keys() {
            if !keys.contains(key) {
                keys.insert(key.clone());
            }
        }
    }

    Ok(keys.into_iter().collect())
}

fn row(sample: &MetricSample, keys: &[String]) -> String {
    let averages = keys.iter().map(|key| {
        sample
            .readings
            .get(key)
            .map_or_else(String::new, |reading| reading.summary().1.to_string())
    });

    line(
        sample.recorded_at.format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
        averages,
    )
}

fn line(first: String, others: impl Iterator<Item = String>) -> String {
    let mut line = std::iter::once(first).chain(others).collect::<Vec<_>>().join(",");
    line.push('\n');

    line
}

/// Names come from the servers, such as mount points and containers: a spreadsheet must neither
/// run them as a formula nor split them into several cells.
fn text_cell(text: &str) -> String {
    let text = if text.starts_with(['=', '+', '-', '@', '\t', '\r', '\n']) {
        format!("'{text}")
    } else {
        text.to_owned()
    };

    if text.contains([',', ';', '"', '\r', '\n']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_can_neither_be_a_formula_nor_leave_its_cell() {
        for (name, cell) in [
            ("disk.used[/data]", "disk.used[/data]"),
            ("=HYPERLINK(1)", "'=HYPERLINK(1)"),
            ("@SUM(1)", "'@SUM(1)"),
            ("disk.used[/a,b]", "\"disk.used[/a,b]\""),
            ("disk.used[/a\"b]", "\"disk.used[/a\"\"b]\""),
            ("-1,2", "\"'-1,2\""),
            ("a\nb", "\"a\nb\""),
        ] {
            assert_eq!(text_cell(name), cell);
        }
    }
}
