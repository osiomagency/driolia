use std::collections::BTreeMap;

use laravel::db::{Condition, Json};
use laravel::model::{BelongsTo, Faker, IntoCreate, create, factory, model};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::{Monitor, Server};

/// Values read at once, by metric key: "cpu.usage", "disk.used_percent[/data]", "net.in[eth0]".
pub type Readings = BTreeMap<String, f64>;

/// How much time one stored sample covers. Everything but the minute is a
/// summary kept for longer: lowest, average and highest value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    Minute,
    Quarter,
    Hour,
    Day,
}

impl Resolution {
    pub const ALL: [Self; 4] = [Self::Minute, Self::Quarter, Self::Hour, Self::Day];
    pub const SUMMARIES: [Self; 3] = [Self::Quarter, Self::Hour, Self::Day];

    /// The value stored in the `resolution` column.
    pub const fn seconds(self) -> i64 {
        match self {
            Self::Minute => 60,
            Self::Quarter => 900,
            Self::Hour => 3_600,
            Self::Day => 86_400,
        }
    }

    pub const fn retention_days(self) -> i64 {
        match self {
            Self::Minute => 3,
            Self::Quarter => 15,
            Self::Hour => 100,
            Self::Day => 1_100,
        }
    }
}

/// One value at the minute resolution, or a summary of a period at the others.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Reading {
    Value(f64),
    /// Lowest, average and highest value, and how many values were seen.
    Summary(f64, f64, f64, u64),
}

impl Reading {
    /// Lowest, average, highest and count, whatever the resolution.
    pub fn summary(self) -> (f64, f64, f64, u64) {
        match self {
            Self::Value(value) => (value, value, value, 1),
            Self::Summary(lowest, average, highest, count) => (lowest, average, highest, count),
        }
    }
}

/// Everything that was read at once on a server or by a monitor.
#[model]
pub struct MetricSample {
    pub id: i64,
    pub server_id: Option<i64>,
    pub monitor_id: Option<i64>,
    /// `Resolution::seconds()`.
    pub resolution: i64,
    pub recorded_at: Timestamp,
    pub readings: Json<BTreeMap<String, Reading>>,

    #[belongs_to]
    pub server: BelongsTo<Option<Server>>,
    #[belongs_to]
    pub monitor: BelongsTo<Option<Monitor>>,
}

impl MetricSample {
    pub fn at_resolution(resolution: Resolution) -> Condition {
        MetricSample::resolution.eq(resolution.seconds())
    }

    /// The samples kept for longer than their resolution deserves.
    pub fn is_expired(resolution: Resolution) -> Condition {
        let oldest = laravel::now().timestamp() - (resolution.retention_days() * 24).hours();

        Self::at_resolution(resolution) & MetricSample::recorded_at.lt(oldest)
    }
}

#[factory(MetricSample)]
pub struct MetricSampleFactory;

impl MetricSampleFactory {
    /// One reading of a healthy server. Pass `server: &server` or `monitor: &monitor`.
    fn definition(_fake: &mut Faker) -> impl IntoCreate<MetricSample> {
        let readings: BTreeMap<String, Reading> = [("up", 1.0), ("cpu.usage", 12.0), ("memory.used_percent", 25.0)]
            .map(|(key, value)| (key.to_owned(), Reading::Value(value)))
            .into();

        create!(MetricSample {
            resolution: Resolution::Minute.seconds(),
            recorded_at: laravel::now(),
            readings,
        })
    }
}
