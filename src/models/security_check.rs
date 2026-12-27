use std::collections::BTreeMap;

use laravel::db;
use laravel::model::{BelongsTo, model};
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::time::civil::Date;
use serde::{Deserialize, Serialize};

use crate::models::Server;

/// What the last security check of a server read. A server has one at most.
#[model]
pub struct SecurityCheck {
    pub id: i64,
    pub server_id: i64,
    /// None until a check has ended well once.
    pub facts: Option<SecurityFacts>,
    pub checked_at: Option<Timestamp>,
    /// Those of the last attempt, whatever came out of it.
    pub started_at: Option<Timestamp>,
    pub ended_at: Option<Timestamp>,
    pub last_error: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub server: BelongsTo<Server>,
}

impl SecurityCheck {
    /// Beyond that, a check that did not end was cut, for example by a restart of the panel.
    const LONGEST_MINUTES: i64 = 3;

    pub fn is_running(&self) -> bool {
        self.started_at.is_some_and(|started_at| {
            started_at > laravel::now().timestamp() - Self::LONGEST_MINUTES.minutes()
                && self.ended_at.is_none_or(|ended_at| ended_at < started_at)
        })
    }
}

/// None always means that the server did not say, never that all is well.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, db::Json)]
#[serde(default)]
pub struct SecurityFacts {
    /// Whether the script ran as root. Without it most of the rest is unknown.
    pub as_root: bool,
    pub ssh: Option<SshFacts>,
    pub weak_keys: Option<Vec<WeakKey>>,
    pub host_keys: Vec<FileRights>,
    pub files: Vec<FileRights>,
    /// The accounts without any password that can open a session.
    pub open_accounts: Option<Vec<String>>,
    /// The accounts that have the rights of root under another name.
    pub other_roots: Option<Vec<String>>,
    /// Who becomes root without a password: accounts, or groups when they start with "%".
    pub free_sudoers: Option<Vec<String>>,
    pub firewall: Option<Firewall>,
    pub services: Option<Vec<SensitiveService>>,
    pub guard: Option<Guard>,
    pub updates: Option<PendingFixes>,
    pub reboot: Option<PendingReboot>,
    pub installs_fixes_alone: Option<bool>,
    pub support: Option<Support>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SshFacts {
    /// False on a server that only an agent connects, without any SSH server.
    pub is_installed: bool,
    pub accepts_passwords: bool,
    pub accepts_empty_passwords: bool,
    /// The accounts that have a password and that SSH lets in with it. None when they could not be read.
    pub password_accounts: Option<Vec<String>>,
    /// Recent versions slow down by themselves those who try too often.
    pub slows_attempts: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WeakKey {
    pub kind: String,
    pub bits: i64,
    pub account: String,
    pub comment: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileRights {
    pub path: String,
    /// In octal, as `chmod` takes it.
    pub mode: String,
    pub owner: String,
    pub group: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Firewall {
    pub name: String,
    /// Whether what nobody opened is refused.
    pub filters: bool,
    /// The same over IPv6, None when the server has no address there.
    pub filters_v6: Option<bool>,
}

/// A service that has nothing to do on the Internet, and listens on more than the server itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SensitiveService {
    pub port: i64,
    /// The port it usually listens on, which says what it is.
    pub usual_port: i64,
    pub process: String,
    pub container: Option<String>,
    pub reach: Reach,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// The firewall refuses strangers.
    Blocked,
    /// The rules of the firewall could not be read, or are too particular to conclude.
    Unknown,
    Open,
}

/// What stands in the way of those who try passwords over and over.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Guard {
    Watching(String),
    /// fail2ban runs, but does not look at SSH.
    LooksElsewhere,
    Missing,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PendingFixes {
    /// When the panel first saw each of them, in Unix time.
    pub packages: BTreeMap<String, i64>,
    /// The age of the list of packages of the server, in seconds.
    pub index_age: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PendingReboot {
    pub is_needed: bool,
    pub since: Option<i64>,
    /// What waits for it: packages, or the kernel that is installed.
    pub causes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Support {
    /// "Debian 13"
    pub system: String,
    /// The last day with security updates, None when the panel does not know it.
    pub ends_on: Option<Date>,
}
