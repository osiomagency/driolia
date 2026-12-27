use laravel::prelude::*;
use serde::{Deserialize, Serialize};

use crate::support::format;

/// What a metric is counted in. resources/js/app.js formats the same units on the charts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Count,
    Percent,
    Bytes,
    BytesPerSecond,
    PerSecond,
    Milliseconds,
    Seconds,
    Duration,
    Days,
    Celsius,
    State,
}

impl Unit {
    pub const ALL: [Self; 11] = [
        Self::Count,
        Self::Percent,
        Self::Bytes,
        Self::BytesPerSecond,
        Self::PerSecond,
        Self::Milliseconds,
        Self::Seconds,
        Self::Duration,
        Self::Days,
        Self::Celsius,
        Self::State,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::Percent => "percent",
            Self::Bytes => "bytes",
            Self::BytesPerSecond => "bytes_per_second",
            Self::PerSecond => "per_second",
            Self::Milliseconds => "milliseconds",
            Self::Seconds => "seconds",
            Self::Duration => "duration",
            Self::Days => "days",
            Self::Celsius => "celsius",
            Self::State => "state",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|unit| unit.as_str() == name)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Count => "Nombre",
            Self::Percent => "Pourcentage",
            Self::Bytes => "Octets",
            Self::BytesPerSecond => "Octets par seconde",
            Self::PerSecond => "Par seconde",
            Self::Milliseconds => "Millisecondes",
            Self::Seconds => "Secondes",
            Self::Duration => "Durée, en secondes",
            Self::Days => "Jours",
            Self::Celsius => "Degrés Celsius",
            Self::State => "Oui ou non (1 ou 0)",
        }
    }

    /// How a threshold in this unit is typed in a form.
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Count => "nombre",
            Self::Percent => "%",
            Self::Bytes => "octets",
            Self::BytesPerSecond => "octets/s",
            Self::PerSecond => "par seconde",
            Self::Milliseconds => "ms",
            Self::Seconds | Self::Duration => "secondes",
            Self::Days => "jours",
            Self::Celsius => "°C",
            Self::State => "1 ou 0",
        }
    }

    pub fn format(self, value: impl Into<Option<f64>>) -> String {
        let Some(value) = value.into() else {
            return "—".to_owned();
        };
        let small_decimals = if value.abs() < 10.0 { 1 } else { 0 };

        match self {
            Self::Count => format::number(value, if value.abs() < 100.0 { 2 } else { 0 }),
            Self::Percent => format!("{} %", format::number(value, small_decimals)),
            Self::Bytes => format::bytes(value),
            Self::BytesPerSecond => format!("{}/s", format::bytes(value)),
            Self::PerSecond => format!("{} /s", format::number(value, small_decimals)),
            Self::Milliseconds => format!("{} ms", format::number(value, 0)),
            Self::Seconds => format!("{} s", format::number(value, 1)),
            Self::Duration => format::duration(value as i64),
            Self::Days => format!("{} j", format::number(value, 0)),
            Self::Celsius => format!("{} °C", format::number(value, 0)),
            Self::State => (if value >= 1.0 { "oui" } else { "non" }).to_owned(),
        }
    }
}
