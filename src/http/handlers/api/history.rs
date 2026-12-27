//! The history of servers and of monitors as their charts show it: 240 points at most for each metric.

use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::invalid;
use serde::Serialize;

use super::check_parameters;
use crate::models::Source;
use crate::monitoring::history::{self, MAX_POINTS, Window};
use crate::monitoring::metric_catalog::{self, MetricCatalog, MetricDescription};
use crate::support::time_range::TimeRange;

#[laravel::query]
#[derive(Serialize)]
pub struct Period {
    range: Option<TimeRange>,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    points: Option<i64>,
    /// Keys separated by commas. A key without its instance stands for all of them.
    metrics: Option<String>,
}

#[derive(Serialize)]
pub struct History {
    #[serde(flatten)]
    span: Span,
    series: Vec<Series>,
}

/// What period an answer covers.
#[derive(Serialize)]
#[serde(untagged)]
pub enum Span {
    Range {
        range: TimeRange,
    },
    Dates {
        from: Timestamp,
        to: Timestamp,
        /// The seconds that each point stands for.
        step: i64,
        /// How long without a point before a line should be interrupted.
        gap_seconds: i64,
    },
}

#[derive(Serialize)]
pub struct Series {
    #[serde(flatten)]
    metric: MetricDescription,
    points: Vec<Point>,
}

#[derive(Serialize)]
struct Point {
    time: Timestamp,
    average: f64,
    lowest: f64,
    highest: f64,
}

pub async fn of(source: Source<'_>, request: &Request, period: Period) -> laravel::Result<Json<History>> {
    check_parameters(request, &period)?;

    let (window, span) = window(period.range, period.from, period.to, period.points)?;
    let wanted: Option<Vec<&str>> = period.metrics.as_deref().map(split_list);
    let is_wanted = |key: &str| {
        wanted
            .as_ref()
            .is_none_or(|metrics| metrics.iter().any(|metric| metric_catalog::covers(metric, key)))
    };
    let history = history::History::read(source, window).await?;
    let series = series_of(&MetricCatalog::load().await?, &history, is_wanted)?;

    Ok(Json(History { span, series }))
}

/// Either a period that ends now, or one between two dates.
pub fn window(
    range: Option<TimeRange>,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    points: Option<i64>,
) -> laravel::Result<(Window, Span)> {
    let Some(from) = from else {
        if to.is_some() {
            invalid!(to => "Ajoute « from » pour donner une date de fin.");
        }

        if points.is_some() {
            invalid!(points => "Ajoute « from » pour choisir le nombre de points.");
        }

        let range = range.unwrap_or_default();

        return Ok((Window::until_now(range, range.resolution()), Span::Range { range }));
    };

    if range.is_some() {
        invalid!(range => "Choisis entre « range » et « from ».");
    }

    let to = to.unwrap_or_else(|| laravel::now().timestamp());

    if from >= to {
        invalid!(from => "Le début doit être avant la fin.");
    }

    let window = Window::between(from, to, points.unwrap_or(MAX_POINTS).clamp(1, MAX_POINTS))?;
    let span = Span::Dates {
        from,
        to,
        step: window.step,
        gap_seconds: window.gap_seconds(),
    };

    Ok((window, span))
}

pub fn split_list(list: &str) -> Vec<&str> {
    list.split(',').map(str::trim).filter(|item| !item.is_empty()).collect()
}

pub fn series_of(
    catalog: &MetricCatalog,
    history: &history::History,
    is_wanted: impl Fn(&str) -> bool,
) -> laravel::Result<Vec<Series>> {
    let keys = history.series.keys().filter(|key| is_wanted(key));

    catalog
        .describe_all(keys)
        .into_iter()
        .map(|metric| {
            let points = history.series[&metric.key]
                .iter()
                .map(|point| {
                    Ok(Point {
                        time: Timestamp::from_second(point.time)?,
                        average: point.average,
                        lowest: point.lowest,
                        highest: point.highest,
                    })
                })
                .collect::<laravel::Result<_>>()?;

            Ok(Series { metric, points })
        })
        .collect()
}
