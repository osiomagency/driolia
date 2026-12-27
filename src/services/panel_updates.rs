//! Tells whether a newer version of the panel was published. It installs nothing: that takes the rights of root,
//! which the panel does not have.

use laravel::http::client;
use laravel::model::update;
use laravel::prelude::*;
use laravel::str::Str;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::PanelUpdates;

pub const INSTALLED_VERSION: &str = env!("CARGO_PKG_VERSION");

const RELEASES_API: &str = "https://api.github.com/repos/osiomagency/driolia/releases";
const RELEASES_PAGE: &str = "https://github.com/osiomagency/driolia/releases/tag";
const INTERVAL_HOURS: i64 = 24;
const TIMEOUT_SECONDS: i64 = 10;
const MAX_ERROR_LENGTH: usize = 300;

/// Compared number by number: 0.10.0 comes after 0.9.0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Version([u64; 3]);

impl Version {
    fn parse(text: &str) -> Option<Self> {
        let numbers: Vec<u64> = text
            .split('.')
            .map(|number| number.parse().ok())
            .collect::<Option<_>>()?;

        numbers.try_into().ok().map(Self)
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

impl Release {
    /// Only the versions of the panel: the Grafana plugin has tags of its own.
    fn version(&self) -> Option<Version> {
        Version::parse(self.tag_name.strip_prefix('v')?).filter(|_| !self.draft && !self.prerelease)
    }
}

/// A version to install, for the banner and the settings.
#[derive(Clone, Debug, Serialize)]
pub struct NewVersion {
    number: String,
    installed: &'static str,
    /// What is new in it.
    url: String,
}

/// The published version that is newer than this one, as of the last check.
pub fn newer_version(updates: &PanelUpdates) -> Option<NewVersion> {
    let number = updates.latest_version.as_ref().filter(|_| updates.is_enabled)?;

    (Version::parse(number)? > Version::parse(INSTALLED_VERSION)?).then(|| NewVersion {
        number: number.clone(),
        installed: INSTALLED_VERSION,
        url: format!("{RELEASES_PAGE}/v{number}"),
    })
}

/// After a failure, the next pass tries again.
pub fn is_due(updates: &PanelUpdates) -> bool {
    let is_old = |checked_at: Timestamp| checked_at <= laravel::now().timestamp() - INTERVAL_HOURS.hours();

    updates.is_enabled && (updates.error.is_some() || updates.checked_at.is_none_or(is_old))
}

/// Ask GitHub for the newest version and remember it, or why it could not be read.
pub async fn check(updates: &mut PanelUpdates) -> laravel::Result<()> {
    match newest_published().await {
        Ok(version) => {
            update!(updates {
                latest_version: version,
                checked_at: laravel::now(),
                error: None::<String>,
            })
            .await?;
        }
        Err(reason) => {
            update!(updates {
                error: reason.limit(MAX_ERROR_LENGTH)
            })
            .await?;
        }
    }

    Ok(())
}

async fn newest_published() -> Result<Option<String>, String> {
    let releases: Vec<Release> = client::get(RELEASES_API)
        .query([("per_page", 30)])
        .header("user-agent", "Driolia")
        .accept("application/vnd.github+json")
        .timeout(TIMEOUT_SECONDS.seconds())
        .ensure_successful()
        .await
        .and_then(|response| response.json())
        .map_err(|error| describe_failure(&error))?;

    Ok(releases
        .iter()
        .filter_map(Release::version)
        .max()
        .map(|Version([major, minor, patch])| format!("{major}.{minor}.{patch}")))
}

fn describe_failure(error: &client::Error) -> String {
    if let Some(response) = error.response() {
        return match response.status().as_u16() {
            403 | 429 => "GitHub a reçu trop de demandes depuis cette adresse.".to_owned(),
            status => format!("GitHub a répondu {status}."),
        };
    }

    if error.is_timeout() {
        "GitHub n'a pas répondu à temps.".to_owned()
    } else {
        "GitHub est injoignable, ou sa réponse est illisible.".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::Version;

    #[test]
    fn versions_are_compared_number_by_number() {
        assert!(Version::parse("0.10.0") > Version::parse("0.9.12"));
        assert!(Version::parse("1.0.0") > Version::parse("0.99.99"));

        for text in ["1.0", "1.0.0.0", "1.0.0-beta", "", "a.b.c"] {
            assert_eq!(Version::parse(text), None, "{text}");
        }
    }
}
