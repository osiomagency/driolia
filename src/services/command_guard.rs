//! Refuses the dangerous commands of a role, one by one, right before bash runs them: see `command_guard.sh`.
//!
//! It stops mistakes and most detours, not somebody who is determined: a program can always do what its name does not
//! say. What nobody can get around is `limited_shell`, which this comes on top of.

use base64::prelude::*;

use crate::models::Server;
use crate::services::limited_shell;
use crate::support::posix;

const GUARD: &str = include_str!("command_guard.sh");

/// How the commands that an account writes are run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommandLimits {
    /// Whether they run without the rights to change the server.
    pub is_limited: bool,
    /// The patterns it may not run, see `dangerous_commands`.
    pub blocked: Vec<String>,
}

impl CommandLimits {
    /// This command, for any shell the panel may land in.
    pub fn command(&self, server: &Server, command: &str) -> String {
        if self.blocked.is_empty() && !self.is_limited {
            return command.to_owned();
        }

        let guarded = if self.blocked.is_empty() {
            format!("sh -c {}", posix::quote(command))
        } else {
            let script = encoded(&format!("{}eval \"$1\"", self.guard()));

            self.in_bash(
                &format!("--norc -c \"$({script})\" driolia {}", posix::quote(command)),
                &format!("sh -c {}", posix::quote(command)),
            )
        };

        self.with_rights(server, &guarded)
    }

    /// An interactive shell, or None when that of the account the panel connects with will do.
    pub fn session(&self, server: &Server) -> Option<String> {
        if self.blocked.is_empty() && !self.is_limited {
            return None;
        }

        let guarded = if self.blocked.is_empty() {
            self.in_bash("--norc -i", "sh -i")
        } else {
            let prompt = if self.is_limited {
                ""
            } else {
                "PS1='\\u@\\h:\\w\\$ '\nalias ls='ls --color=auto'\n"
            };
            // The commands of the profile could open another shell, or change what the guard relies on.
            let script = encoded(&format!("{prompt}{}", self.guard()));

            self.in_bash(
                &format!("--norc -c 'exec bash --noprofile --rcfile <({script}) -i'"),
                "sh -i",
            )
        };

        Some(self.with_rights(server, &guarded))
    }

    /// Without bash there is no guard: only an account without rights may go on.
    fn in_bash(&self, arguments: &str, otherwise: &str) -> String {
        let otherwise = if self.is_limited {
            format!("exec {otherwise}")
        } else {
            "echo \"Il manque bash sur ce serveur : ton rôle ne peut rien y lancer.\" >&2; exit 126".to_owned()
        };

        format!("if command -v bash >/dev/null 2>&1; then exec bash --noprofile {arguments}; else {otherwise}; fi")
    }

    fn with_rights(&self, server: &Server, script: &str) -> String {
        if self.is_limited {
            limited_shell::run(server, script)
        } else {
            format!("sh -c {}", posix::quote(script))
        }
    }

    fn guard(&self) -> String {
        let (targets, commands): (Vec<&str>, Vec<&str>) = self
            .blocked
            .iter()
            .map(String::as_str)
            .partition(|pattern| pattern.starts_with('>'));
        let mut names: Vec<&str> = commands
            .iter()
            .filter_map(|pattern| pattern.split(' ').next())
            .collect();
        names.sort_unstable();
        names.dedup();
        let list = |words: Vec<&str>| words.into_iter().map(posix::quote).collect::<Vec<_>>().join(" ");

        format!(
            "__driolia_patterns=({})\n__driolia_names={}\n__driolia_targets=({})\n{}",
            list(commands),
            posix::quote(&format!("@({})", names.join("|"))),
            list(
                targets
                    .into_iter()
                    .map(|target| target.trim_start_matches(['>', ' ']))
                    .collect()
            ),
            GUARD.replace('\r', ""),
        )
    }
}

/// The command that prints this script back. Quoted several times over, it would grow out of hand.
fn encoded(script: &str) -> String {
    format!("echo {} | base64 -d", BASE64_STANDARD.encode(script))
}
