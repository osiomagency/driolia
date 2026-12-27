use laravel::prelude::*;
use serde_json::json;

use crate::http::handlers::{access_events, monitors, servers};
use crate::models::{Problem, ProblemState, Severity, Source};
use crate::support::format;

/// One alert, worded once for every channel.
#[derive(Clone, Debug)]
pub struct AlertMessage {
    pub title: String,
    pub body: String,
    pub url: String,
    pub severity: Severity,
    pub is_resolved: bool,
    /// The same thing for machines, sent to JSON webhooks.
    pub data: serde_json::Value,
}

impl AlertMessage {
    /// The source is the server or the monitor that has the problem.
    pub fn about(problem: &Problem, source: Source<'_>) -> laravel::Result<Self> {
        let is_resolved = problem.state != ProblemState::Open;
        let label = if is_resolved {
            "Résolu"
        } else {
            problem.severity.label()
        };
        let body = if is_resolved {
            format!(
                "Revenu à la normale après {}.",
                format::duration(problem.duration_in_seconds())
            )
        } else {
            problem.detail.clone().unwrap_or_default()
        };
        let url = match source {
            Source::Server(server) => route!(servers::show, server.id)?,
            Source::Monitor(monitor) => route!(monitors::show, monitor.id)?,
        };

        Ok(Self {
            title: on_one_line(&format!("{label} : {} sur {}", problem.title(), source.name())),
            body,
            severity: problem.severity,
            is_resolved,
            data: json!({
                "event": if is_resolved { "problem.resolved" } else { "problem.opened" },
                "id": problem.id,
                "name": problem.title(),
                "severity": problem.severity,
                "source": source.name(),
                "metric": problem.metric_key,
                "value": problem.value,
                "threshold": problem.threshold,
                "detail": problem.detail,
                "opened_at": problem.opened_at,
                "resolved_at": problem.resolved_at,
                "url": url,
            }),
            url,
        })
    }

    /// Something about who can enter the panel.
    pub fn access(event: &str, severity: Severity, title: &str, body: &str) -> laravel::Result<Self> {
        let title = on_one_line(title);
        let body = on_one_line(body);
        let url = route!(access_events::index)?;

        Ok(Self {
            severity,
            is_resolved: false,
            data: json!({ "event": event, "severity": severity, "detail": body, "url": url }),
            title,
            body,
            url,
        })
    }

    pub fn test() -> laravel::Result<Self> {
        let url = route!(servers::index)?;

        Ok(Self {
            title: format!("Test des alertes de {}", laravel::config().app.name),
            body: "Ce canal reçoit bien les alertes du panel.".to_owned(),
            severity: Severity::Info,
            is_resolved: false,
            data: json!({ "event": "test", "url": url }),
            url,
        })
    }

    /// The color that sums the message up, as 0xRRGGBB.
    pub fn color(&self) -> u32 {
        match self.severity {
            _ if self.is_resolved => 0x1F_B4_6B,
            Severity::Critical => 0xE5_38_3B,
            Severity::Warning => 0xF0_A0_20,
            Severity::Info => 0x2A_5B_D7,
        }
    }
}

/// A title becomes the subject of an e-mail, which cannot hold a line break.
fn on_one_line(text: &str) -> String {
    text.split(|character: char| character.is_whitespace() || character.is_control())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}
