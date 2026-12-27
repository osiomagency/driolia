//! What was recorded, exactly as it is kept: made to be copied elsewhere, a page after the other.

use std::collections::BTreeMap;

use laravel::pagination::CursorPaginator;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use super::{check_parameters, per_page};
use crate::models::{MetricSample, Reading, Resolution, Source};

#[derive(Clone, Copy, Default, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Detail {
    #[default]
    Minute,
    Quarter,
    Hour,
    Day,
}

impl From<Detail> for Resolution {
    fn from(detail: Detail) -> Self {
        match detail {
            Detail::Minute => Self::Minute,
            Detail::Quarter => Self::Quarter,
            Detail::Hour => Self::Hour,
            Detail::Day => Self::Day,
        }
    }
}

#[laravel::query]
#[derive(Serialize)]
pub struct Filters {
    resolution: Option<Detail>,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    per_page: Option<u64>,
}

#[derive(Serialize)]
pub struct Sample {
    recorded_at: Timestamp,
    readings: BTreeMap<String, SampleReading>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum SampleReading {
    Value(f64),
    Summary {
        lowest: f64,
        average: f64,
        highest: f64,
        count: u64,
    },
}

impl From<Reading> for SampleReading {
    fn from(reading: Reading) -> Self {
        match reading {
            Reading::Value(value) => Self::Value(value),
            Reading::Summary(lowest, average, highest, count) => Self::Summary {
                lowest,
                average,
                highest,
                count,
            },
        }
    }
}

/// The samples of a source, the oldest first. `from` is included and `to` is not, so that periods follow one another.
pub async fn of(
    source: Source<'_>,
    request: &Request,
    filters: Filters,
) -> laravel::Result<Json<CursorPaginator<Sample>>> {
    check_parameters(request, &filters)?;

    let mut samples = MetricSample::query()
        .filter(source.has_sample())
        .filter(MetricSample::at_resolution(
            filters.resolution.unwrap_or_default().into(),
        ));

    if let Some(from) = filters.from {
        samples = samples.filter(MetricSample::recorded_at.ge(from));
    }

    if let Some(to) = filters.to {
        samples = samples.filter(MetricSample::recorded_at.lt(to));
    }

    let samples = samples
        .order_by(MetricSample::recorded_at)
        .order_by(MetricSample::id)
        .cursor_paginate(per_page(filters.per_page))
        .await?
        .with_query_string()
        .map(|sample| Sample {
            recorded_at: sample.recorded_at,
            readings: sample
                .readings
                .iter()
                .map(|(key, reading)| (key.clone(), (*reading).into()))
                .collect(),
        });

    Ok(Json(samples))
}
