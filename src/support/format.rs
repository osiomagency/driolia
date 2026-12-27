//! Formats the numbers and dates shown in the panel, in French.

use laravel::time::Timestamp;
use laravel::time::civil::Date;

const MONTHS: [&str; 12] = [
    "janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc.",
];

/// A size in bytes, for example "7,5 Go".
pub fn bytes(bytes: f64) -> String {
    const UNITS: [&str; 6] = ["o", "Ko", "Mo", "Go", "To", "Po"];

    let mut bytes = bytes.max(0.0);
    let mut unit = 0;

    while bytes >= 1024.0 && unit < UNITS.len() - 1 {
        bytes /= 1024.0;
        unit += 1;
    }

    let decimals = if unit >= 3 && bytes < 100.0 { 1 } else { 0 };

    format!("{} {}", fixed(bytes, decimals), UNITS[unit])
}

/// A number with at most this many decimals, for example "1 204" or "0,42".
pub fn number(value: f64, max_decimals: usize) -> String {
    let formatted = fixed(value, max_decimals);

    if max_decimals == 0 {
        return formatted;
    }

    formatted.trim_end_matches('0').trim_end_matches(',').to_owned()
}

/// A duration in seconds, for example "12 j 4 h".
pub fn duration(seconds: i64) -> String {
    let seconds = seconds.max(0);
    let (days, hours, minutes) = (seconds / 86_400, seconds % 86_400 / 3_600, seconds % 3_600 / 60);

    if days > 0 {
        format!("{days} j {hours} h")
    } else if hours > 0 {
        format!("{hours} h {minutes} min")
    } else {
        format!("{minutes} min")
    }
}

/// The share of a total that is used, as a whole percentage between 0 and 100.
pub fn percent(used: f64, total: f64) -> i64 {
    if total == 0.0 {
        return 0;
    }

    (used / total * 100.0).round().clamp(0.0, 100.0) as i64
}

/// A number typed the French way or not: "62,5" or "62.5".
pub fn decimal(text: &str) -> Option<f64> {
    text.replace(',', ".")
        .parse()
        .ok()
        .filter(|number: &f64| number.is_finite())
}

/// How long ago something happened, for example "il y a 3 min".
pub fn ago(moment: Timestamp) -> String {
    let seconds = laravel::now().timestamp().as_second() - moment.as_second();

    if seconds.abs() < 5 {
        return "à l'instant".to_owned();
    }

    let amount = match seconds.abs() {
        0..60 => format!("{} s", seconds.abs()),
        60..3_600 => format!("{} min", seconds.abs() / 60),
        3_600..86_400 => format!("{} h", seconds.abs() / 3_600),
        86_400..2_592_000 => format!("{} j", seconds.abs() / 86_400),
        2_592_000..31_536_000 => format!("{} mois", seconds.abs() / 2_592_000),
        _ => format!("{} an(s)", seconds.abs() / 31_536_000),
    };

    if seconds >= 0 {
        format!("il y a {amount}")
    } else {
        format!("dans {amount}")
    }
}

/// A date and time in the timezone of the panel, for example "26 déc. 2026 à 14:05".
pub fn moment(moment: Timestamp) -> String {
    let timezone = laravel::config()
        .section::<crate::config::panel::Panel>()
        .timezone
        .clone();
    let local = moment
        .in_tz(&timezone)
        .or_else(|_| moment.in_tz("UTC"))
        .expect("UTC always exists");

    format!(
        "{} {} {} à {:02}:{:02}",
        local.day(),
        MONTHS[local.month() as usize - 1],
        local.year(),
        local.hour(),
        local.minute()
    )
}

/// A date alone, for example "30 juin 2030".
pub fn day(date: Date) -> String {
    format!("{} {} {}", date.day(), MONTHS[date.month() as usize - 1], date.year())
}

fn fixed(value: f64, decimals: usize) -> String {
    let formatted = format!("{value:.decimals$}");
    let (sign, digits) = match formatted.strip_prefix('-') {
        Some(digits) if digits.chars().any(|digit| ('1'..='9').contains(&digit)) => ("-", digits),
        Some(digits) => ("", digits),
        None => ("", formatted.as_str()),
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));

    let mut grouped = String::new();

    for (index, digit) in whole.chars().enumerate() {
        if index > 0 && (whole.len() - index).is_multiple_of(3) {
            grouped.push(' ');
        }

        grouped.push(digit);
    }

    if fraction.is_empty() {
        format!("{sign}{grouped}")
    } else {
        format!("{sign}{grouped},{fraction}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_written_in_french() {
        assert_eq!(bytes(8_000_000_000.0), "7,5 Go");
        assert_eq!(bytes(512.0), "512 o");
        assert_eq!(number(1204.0, 2), "1 204");
        assert_eq!(number(0.42, 2), "0,42");
        assert_eq!(number(-0.001, 2), "0");
        assert_eq!(number(100.0, 0), "100");
        assert_eq!(duration(1_051_200), "12 j 4 h");
        assert_eq!(percent(1.0, 3.0), 33);
        assert_eq!(percent(1.0, 0.0), 0);
    }
}
