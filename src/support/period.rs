use laravel::time::Timestamp;
use serde::Serialize;

use crate::monitoring::history::{MAX_POINTS, Window};
use crate::support::format;
use crate::support::time_range::TimeRange;

/// With more servers than this, the minutes of the last day would be too many to read at once.
const MAX_DETAILED: usize = 2;

/// Shorter, there would be nothing to draw.
const MIN_SECONDS: i64 = 300;

/// The part of the past a dashboard shows: what led to now, or what was picked on a chart.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Period {
    Last(TimeRange),
    Between(Timestamp, Timestamp),
}

/// What the views write about a period.
#[derive(Clone, Debug, Serialize)]
pub struct PeriodLabels {
    pub start: String,
    pub end: String,
    /// Follows a figure: "maximum sur 24 h".
    pub during: String,
}

impl Period {
    /// `from` and `to` are Unix times. Without both, or when they make no sense, the range that ends now.
    pub fn new(range: TimeRange, from: Option<i64>, to: Option<i64>) -> Self {
        let now = laravel::now().timestamp().as_second();
        let picked = from.zip(to).and_then(|(from, to)| {
            let to = to.min(now);
            let from = from.max(0).min(to - MIN_SECONDS);

            Timestamp::from_second(from).ok().zip(Timestamp::from_second(to).ok())
        });

        match picked {
            Some((from, to)) => Self::Between(from, to),
            None => Self::Last(range),
        }
    }

    /// Whether it ends now, and moves on with time.
    pub fn is_live(self) -> bool {
        matches!(self, Self::Last(_))
    }

    /// How finely to read it for this many servers.
    pub fn window(self, sources: usize) -> laravel::Result<Window> {
        match self {
            Self::Last(range) if sources <= MAX_DETAILED => Ok(Window::until_now(range, range.resolution())),
            Self::Last(range) => Ok(Window::until_now(range, range.overview_resolution())),
            Self::Between(from, to) => Window::between(from, to, MAX_POINTS),
        }
    }

    pub fn labels(self) -> PeriodLabels {
        match self {
            Self::Last(range) => PeriodLabels {
                start: format!("Il y a {}", range.label()),
                end: "Maintenant".to_owned(),
                during: format!("sur {}", range.label()),
            },
            Self::Between(from, to) => PeriodLabels {
                start: format::moment(from),
                end: format::moment(to),
                during: "sur la période choisie".to_owned(),
            },
        }
    }
}
