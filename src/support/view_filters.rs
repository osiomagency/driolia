//! Filters shared by every template: `{{ value|bytes }}`, `{{ server.status|label("status") }}`.

use laravel::time::Timestamp;
use laravel::view::minijinja::value::Value;
use laravel::view::minijinja::{Environment, Error, ErrorKind};

use crate::support::format;
use crate::support::panel_command::{collector_command, panel_command, update_command};
use crate::support::units::Unit;

pub fn register(environment: &mut Environment<'static>) {
    // What `share_layout` replaces with the rights of the account. A view rendered without them allows nothing.
    environment.add_global("can", Value::from_iter::<[(&str, bool); 0]>([]));
    environment.add_filter("bytes", |value: Option<f64>| format::bytes(value.unwrap_or(0.0)));
    environment.add_filter("number", |value: f64, decimals: Option<usize>| {
        format::number(value, decimals.unwrap_or(2))
    });
    environment.add_filter("duration", |seconds: Option<f64>| {
        format::duration(seconds.unwrap_or(0.0) as i64)
    });
    environment.add_filter("unit", format_unit);
    environment.add_filter("ago", |moment: Value| with_timestamp(&moment, format::ago));
    environment.add_filter("moment", |moment: Value| with_timestamp(&moment, format::moment));
    environment.add_filter("label", label);
    environment.add_filter("panel_command", |arguments: String| panel_command(&arguments));
    environment.add_function("collector_command", collector_command);
    environment.add_function("update_command", update_command);
    environment.add_filter("strip_lines", |text: String| {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    });
}

/// `{{ 12.5|unit("percent") }}` gives "13 %"; a missing value gives "—".
fn format_unit(value: Option<f64>, unit: String) -> Result<String, Error> {
    Unit::from_name(&unit)
        .map(|unit| unit.format(value))
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperation, format!("unknown unit `{unit}`")))
}

fn with_timestamp(value: &Value, format: impl Fn(Timestamp) -> String) -> Result<String, Error> {
    if value.is_none() || value.is_undefined() {
        return Ok("—".to_owned());
    }

    value
        .to_string()
        .parse()
        .map(format)
        .map_err(|_| Error::new(ErrorKind::InvalidOperation, format!("`{value}` is not a timestamp")))
}

/// The French name of an enum value: `{{ problem.severity|label("severity") }}`.
fn label(value: String, kind: String) -> Result<&'static str, Error> {
    let label = match (kind.as_str(), value.as_str()) {
        ("status", "pending") => "En attente",
        ("status", "online") => "En ligne",
        ("status", "offline") => "Hors ligne",
        ("severity", "info") => "Information",
        ("severity", "warning") => "Avertissement",
        ("severity", "critical") => "Critique",
        ("operator", "above") => "au-dessus de",
        ("operator", "below") => "en dessous de",
        ("monitor", "http") => "Site ou API (HTTP)",
        ("monitor", "tcp") => "Port TCP",
        ("channel", "email") => "E-mail",
        ("channel", "discord") => "Discord",
        ("channel", "slack") => "Slack",
        ("channel", "telegram") => "Telegram",
        ("channel", "ntfy") => "ntfy",
        ("channel", "webhook") => "Webhook (JSON)",
        ("range", "1h") => "1 h",
        ("range", "6h") => "6 h",
        ("range", "24h") => "24 h",
        ("range", "7d") => "7 j",
        ("range", "30d") => "30 j",
        ("range", "1y") => "1 an",
        ("unit", name) if Unit::from_name(name).is_some() => {
            return Ok(Unit::from_name(name).expect("just checked").label());
        }
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidOperation,
                format!("no {kind} is called `{value}`"),
            ));
        }
    };

    Ok(label)
}
