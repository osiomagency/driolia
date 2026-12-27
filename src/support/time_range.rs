use laravel::prelude::*;
use serde::{Deserialize, Serialize};

use crate::models::Resolution;

/// The periods the charts can show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Enum)]
pub enum TimeRange {
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "6h")]
    SixHours,
    #[default]
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "30d")]
    Month,
    #[serde(rename = "1y")]
    Year,
}

impl TimeRange {
    pub const ALL: [Self; 6] = [
        Self::Hour,
        Self::SixHours,
        Self::Day,
        Self::Week,
        Self::Month,
        Self::Year,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hour => "1h",
            Self::SixHours => "6h",
            Self::Day => "24h",
            Self::Week => "7d",
            Self::Month => "30d",
            Self::Year => "1y",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Hour => "1 h",
            Self::SixHours => "6 h",
            Self::Day => "24 h",
            Self::Week => "7 j",
            Self::Month => "30 j",
            Self::Year => "1 an",
        }
    }

    pub fn seconds(self) -> i64 {
        match self {
            Self::Hour => 3_600,
            Self::SixHours => 6 * 3_600,
            Self::Day => 86_400,
            Self::Week => 7 * 86_400,
            Self::Month => 30 * 86_400,
            Self::Year => 365 * 86_400,
        }
    }

    /// The samples that give the most detail over this period.
    pub fn resolution(self) -> Resolution {
        match self {
            Self::Hour | Self::SixHours | Self::Day => Resolution::Minute,
            Self::Week => Resolution::Quarter,
            Self::Month => Resolution::Hour,
            Self::Year => Resolution::Day,
        }
    }

    /// Lighter samples, for the pages that compare every server at once.
    pub fn overview_resolution(self) -> Resolution {
        match self {
            Self::Hour => Resolution::Minute,
            Self::SixHours | Self::Day => Resolution::Quarter,
            Self::Week | Self::Month => Resolution::Hour,
            Self::Year => Resolution::Day,
        }
    }
}
