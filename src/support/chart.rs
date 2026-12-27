use serde::Serialize;
use serde_json::json;

use crate::support::units::Unit;

/// What a line sums up to over the period.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Summary {
    pub lowest: f64,
    pub average: f64,
    pub highest: f64,
    pub last: f64,
}

/// A line to draw: Unix time and value of each point, oldest first.
#[derive(Clone, Debug)]
pub struct Series {
    pub label: String,
    pub points: Vec<(i64, f64)>,
    pub summary: Summary,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Line {
    pub label: String,
    pub path: String,
    pub area: String,
    pub summary: Summary,
}

/// SVG paths on a 100 × 100 canvas, time running from left to right.
/// Serialized as is for the `ui.chart` component.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Chart {
    pub unit: Unit,
    pub floor: f64,
    pub ceiling: f64,
    pub lines: Vec<Line>,
    /// JSON for the browser, to read values under the pointer. Times count from the left edge.
    pub data: String,
}

impl Chart {
    /// `start` and `end` are the Unix times of the edges, `gap_seconds` how long without a value before a
    /// line is interrupted, `ceiling` the value of the top edge, chosen from the data when None.
    pub fn new(series: &[Series], start: i64, end: i64, gap_seconds: i64, unit: Unit, ceiling: Option<f64>) -> Self {
        let values = || {
            series
                .iter()
                .flat_map(|series| series.points.iter().map(|(_, value)| *value))
        };
        let lowest = values().fold(0.0, f64::min);
        let highest = values().fold(0.0, f64::max);

        let floor = if lowest < 0.0 { -round_up(-lowest, unit) } else { 0.0 };
        let ceiling = ceiling.unwrap_or_else(|| round_up(highest, unit));
        let canvas = Canvas {
            start,
            end,
            gap_seconds,
            floor,
            ceiling,
        };

        let lines = series
            .iter()
            .map(|series| {
                let (path, area) = canvas.draw(&series.points);

                Line {
                    label: series.label.clone(),
                    path,
                    area,
                    summary: series.summary,
                }
            })
            .collect();

        let values: Vec<_> = series
            .iter()
            .map(|series| {
                let points: Vec<_> = series
                    .points
                    .iter()
                    .map(|(time, value)| (time - start, round(*value)))
                    .collect();

                json!({ "label": series.label, "points": points })
            })
            .collect();

        Self {
            unit,
            floor,
            ceiling,
            lines,
            data: json!({
                "unit": unit,
                "start": start,
                "duration": end - start,
                "gap": gap_seconds,
                "floor": floor,
                "ceiling": ceiling,
                "lines": values,
            })
            .to_string(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }
}

struct Canvas {
    start: i64,
    end: i64,
    gap_seconds: i64,
    floor: f64,
    ceiling: f64,
}

impl Canvas {
    /// The line, and the area between it and zero.
    fn draw(&self, points: &[(i64, f64)]) -> (String, String) {
        let (mut path, mut area) = (String::new(), String::new());

        for segment in points.chunk_by(|previous, next| next.0 - previous.0 <= self.gap_seconds) {
            let corners: Vec<_> = segment
                .iter()
                .map(|(time, value)| (self.horizontal(*time), self.vertical(*value)))
                .filter(|(horizontal, _)| (0.0..=100.0).contains(horizontal))
                .collect();
            let (Some(first), Some(last)) = (corners.first(), corners.last()) else {
                continue;
            };
            let line = corners
                .iter()
                .map(|(horizontal, vertical)| format!("{horizontal} {vertical}"))
                .collect::<Vec<_>>();
            let line = format!("M{}", line.join("L"));
            let base = self.vertical(0.0);

            path.push_str(&line);
            area.push_str(&format!("{line}L{} {base}L{} {base}Z", last.0, first.0));

            // A lone value still needs a length for its round cap to be painted.
            if corners.len() == 1 {
                path.push_str("h0.01");
            }
        }

        (path, area)
    }

    fn horizontal(&self, time: i64) -> f64 {
        round((time - self.start) as f64 / (self.end - self.start) as f64 * 100.0)
    }

    fn vertical(&self, value: f64) -> f64 {
        let share = (value - self.floor) / (self.ceiling - self.floor);

        round(100.0 - share.clamp(0.0, 1.0) * 100.0)
    }
}

/// The first round number that leaves the whole line visible.
fn round_up(value: f64, unit: Unit) -> f64 {
    let is_binary = matches!(unit, Unit::Bytes | Unit::BytesPerSecond);
    let smallest = match unit {
        _ if is_binary => 1024.0,
        Unit::Percent => 5.0,
        _ => 1.0,
    };

    if value <= smallest {
        return smallest;
    }

    let mut magnitude = if is_binary {
        1024_f64.powf(value.log(1024.0).floor())
    } else {
        1.0
    };
    magnitude *= 10_f64.powf((value / magnitude).log10().floor());

    [1.0, 1.5, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0]
        .into_iter()
        .map(|step| step * magnitude)
        .find(|candidate| value <= candidate * 1.0000001)
        .unwrap_or(10.0 * magnitude)
}

fn round(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn series(points: &[(i64, f64)]) -> Series {
        let summary = Summary {
            lowest: 0.0,
            average: 0.0,
            highest: 0.0,
            last: 0.0,
        };

        Series {
            label: "Test".into(),
            points: points.to_vec(),
            summary,
        }
    }

    #[test]
    fn time_runs_from_left_to_right_and_values_from_bottom_to_top() {
        let chart = Chart::new(
            &[series(&[(0, 0.0), (50, 50.0), (100, 100.0)])],
            0,
            100,
            60,
            Unit::Percent,
            Some(100.0),
        );

        assert_eq!(chart.lines[0].path, "M0 100L50 50L100 0");
        assert_eq!(chart.lines[0].area, "M0 100L50 50L100 0L100 100L0 100Z");
    }

    #[test]
    fn a_gap_interrupts_the_line() {
        let chart = Chart::new(
            &[series(&[(0, 0.0), (10, 0.0), (90, 0.0)])],
            0,
            100,
            20,
            Unit::Percent,
            None,
        );

        assert_eq!(chart.lines[0].path, "M0 100L10 100M90 100h0.01");
    }

    #[test]
    fn negative_values_get_room_below_zero() {
        let chart = Chart::new(&[series(&[(0, -10.0), (100, 10.0)])], 0, 100, 100, Unit::Count, None);

        assert_eq!((chart.floor, chart.ceiling), (-10.0, 10.0));
        assert_eq!(chart.lines[0].path, "M0 100L100 0");
        assert_eq!(chart.lines[0].area, "M0 100L100 0L100 50L0 50Z");
    }

    #[test]
    fn the_browser_gets_times_counted_from_the_left_edge() {
        let chart = Chart::new(
            &[series(&[(1000, 12.345), (1100, 20.0)])],
            1000,
            1100,
            60,
            Unit::Percent,
            Some(100.0),
        );
        let data: serde_json::Value = serde_json::from_str(&chart.data).unwrap();

        assert_eq!(
            data,
            json!({
                "unit": "percent",
                "start": 1000,
                "duration": 100,
                "gap": 60,
                "floor": 0.0,
                "ceiling": 100.0,
                "lines": [{ "label": "Test", "points": [[0, 12.35], [100, 20.0]] }],
            })
        );
    }

    #[test]
    fn the_ceiling_is_the_next_round_number() {
        for (highest, unit, ceiling) in [
            (0.0, Unit::Percent, 5.0),
            (0.2, Unit::Count, 1.0),
            (12.0, Unit::Count, 15.0),
            (0.2, Unit::Percent, 5.0),
            (87.0, Unit::Percent, 100.0),
            (840.0, Unit::Milliseconds, 1000.0),
            (3_000_000.0, Unit::Bytes, 3.0 * 1024.0 * 1024.0),
            (3.0 * 1024.0 * 1024.0, Unit::Bytes, 3.0 * 1024.0 * 1024.0),
        ] {
            assert_eq!(round_up(highest, unit), ceiling, "{highest}");
        }
    }
}
