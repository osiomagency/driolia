//! Whether passwords open an account, and what root may do. Both are written in one file of
//! /etc/ssh/sshd_config.d, which comes first: sshd keeps the first value that it reads.

use std::net::IpAddr;

use laravel::prelude::*;
use serde::{Deserialize, Serialize};

use super::report::{Report, RootSignIn};
use crate::services::guarded_change::GuardedChange;
use crate::support::posix;

/// Before the `50-cloud-init.conf` of the cloud images, which accepts passwords.
const FILE: &str = "/etc/ssh/sshd_config.d/00-driolia.conf";

/// The settings the panel writes. Nothing may set them before its own file does.
const SETTINGS: [&str; 4] = [
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "challengeresponseauthentication",
    "permitrootlogin",
];

/// A reload keeps the open sessions, a restart may not.
const RELOAD: &str = r#"reload_sshd() {
    if [ -d /run/systemd/system ]; then
        for unit in ssh sshd; do
            if systemctl is-active --quiet "$unit.service"; then
                systemctl reload "$unit.service" || return 1
                sleep 1
                systemctl is-active --quiet "$unit.service"
                return
            fi
        done
        # Nothing to reload: each connection starts an sshd that reads the new rules.
        systemctl is-active --quiet ssh.socket || systemctl is-active --quiet sshd.socket
    elif command -v rc-service >/dev/null; then
        rc-service sshd reload
    else
        kill -HUP "$(cat /run/sshd.pid)"
    fi
}"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum PasswordRule {
    Refused,
    Accepted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum RootRule {
    KeyOnly,
    Refused,
    Allowed,
    /// Never offered, only kept on the servers that already have it.
    ForcedCommands,
}

impl RootRule {
    pub fn label(self) -> &'static str {
        match self {
            Self::KeyOnly => "Avec une clé seulement",
            Self::Refused => "Refusée",
            Self::Allowed => "Autorisée, même par mot de passe",
            Self::ForcedCommands => "Clés liées à une commande",
        }
    }

    /// The word written in the file, then the one `sshd -T` answers.
    fn words(self) -> (&'static str, &'static str) {
        match self {
            Self::KeyOnly => ("prohibit-password", "without-password"),
            Self::Refused => ("no", "no"),
            Self::Allowed => ("yes", "yes"),
            Self::ForcedCommands => ("forced-commands-only", "forced-commands-only"),
        }
    }
}

impl From<RootSignIn> for RootRule {
    fn from(root: RootSignIn) -> Self {
        match root {
            RootSignIn::KeyOnly => Self::KeyOnly,
            RootSignIn::Refused => Self::Refused,
            RootSignIn::Allowed => Self::Allowed,
            RootSignIn::ForcedCommands => Self::ForcedCommands,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignInRules {
    pub passwords: PasswordRule,
    pub root: RootRule,
}

impl SignInRules {
    /// Those in force, or None when the server did not say.
    pub fn of(report: &Report) -> Option<Self> {
        let is_known = !report.accounts.is_empty() && report.accounts.iter().all(|account| account.rules.is_known());
        let root = report.accounts.iter().find(|account| account.uid == 0);
        let any = report.accounts.first()?;

        is_known.then(|| Self {
            passwords: if report.accounts.iter().any(|account| account.rules.asks_password()) {
                PasswordRule::Accepted
            } else {
                PasswordRule::Refused
            },
            root: root.unwrap_or(any).rules.root_sign_in().into(),
        })
    }

    fn file(self, has_challenge_response: bool) -> String {
        let mut lines =
            vec!["# Écrit par le panel : ses règles de connexion passent avant celles des autres fichiers."];

        match self.passwords {
            PasswordRule::Accepted => lines.push("PasswordAuthentication yes"),
            PasswordRule::Refused => {
                lines.extend(["PasswordAuthentication no", "KbdInteractiveAuthentication no"]);

                if has_challenge_response {
                    lines.push("ChallengeResponseAuthentication no");
                }
            }
        }

        format!("{}\nPermitRootLogin {}\n", lines.join("\n"), self.root.words().0)
    }

    /// What `sshd -T` must answer once the file is in place.
    fn expected(self) -> Vec<&'static str> {
        match self.passwords {
            PasswordRule::Accepted => vec!["passwordauthentication yes"],
            PasswordRule::Refused => vec!["passwordauthentication no", "kbdinteractiveauthentication no"],
        }
    }

    /// Without any guard: `ssh_access::set_rules` has them.
    /// `panel` is the account of the panel and the address it comes from, when it signs in over SSH.
    pub fn change(self, report: &Report, panel: Option<(&str, IpAddr)>) -> GuardedChange {
        let has_challenge_response = report
            .accounts
            .iter()
            .any(|account| account.rules.has_challenge_response());
        let port = report.ports().first().copied().unwrap_or(22);
        let mut checks = Vec::new();
        let mut check = |account: &str, address: &str, lines: &[String]| {
            let lines: Vec<_> = lines.iter().map(|line| posix::quote(line)).collect();

            checks.push(format!(
                "expect {} {} {}",
                posix::quote(account),
                posix::quote(address),
                lines.join(" ")
            ));
        };

        for account in &report.accounts {
            let mut lines: Vec<_> = self.expected().into_iter().map(str::to_owned).collect();

            if account.uid == 0 {
                lines.push(format!("permitrootlogin {}", self.root.words().1));
            }

            check(&account.name, "198.51.100.1", &lines);
        }

        if let Some((account, address)) = panel {
            check(account, &address.to_string(), &["pubkeyauthentication yes".to_owned()]);
        }

        let apply = format!(
            r#"{RELOAD}
expect() {{
    account=$1
    applied=$(sshd -T -C "user=$1,host=$2,addr=$2,laddr=127.0.0.1,lport={port}" | sed 's/^permitrootlogin prohibit-password$/permitrootlogin without-password/')
    shift 2
    for line; do
        printf '%s\n' "$applied" | grep -qxF -e "$line" && continue
        kept=$(printf '%s\n' "$applied" | grep -m 1 "^${{line%% *}} ")
        echo "Le réglage n'a pas pris : pour $account, sshd garde « ${{kept:-rien}} ». Un bloc Match, ou un fichier lu avant celui du panel, en décide autrement."
        return 1
    done
}}
[ -d /run/sshd ] || mkdir -m 755 /run/sshd
new=$(mktemp /etc/ssh/.driolia.XXXXXX)
printf %s {content} > "$new"
mv -f "$new" {FILE}
problem=$(sshd -t 2>&1) || {{ echo "sshd refuse cette configuration : $problem"; exit 1; }}
{checks}
reload_sshd || {{ echo "sshd n'a pas pu relire sa configuration."; exit 1; }}"#,
            content = posix::quote(&self.file(has_challenge_response)),
            checks = checks.join("\n"),
        );

        GuardedChange {
            label: "Changer les règles de connexion SSH".to_owned(),
            save: format!(
                r#"if [ -e {FILE} ] || [ -L {FILE} ]; then cp -a {FILE} "$keep/rules"; else : > "$keep/absent"; fi"#
            ),
            apply,
            undo: format!(
                r#"{RELOAD}
if [ -e "$keep/absent" ]; then
    rm -f {FILE}
else
    rm -f {FILE}.undo
    cp -a "$keep/rules" {FILE}.undo && mv -f {FILE}.undo {FILE}
fi
reload_sshd"#
            ),
        }
    }
}

/// Why the panel cannot write the rules of this server, or None when it can.
pub fn obstacle(report: &Report) -> Option<&'static str> {
    if report.accounts.iter().any(|account| account.rules.combines_methods()) {
        return Some(
            "Ce serveur demande plusieurs preuves à la suite (AuthenticationMethods). \
             Le panel ne touche pas à un réglage aussi fin : change-le à la main.",
        );
    }

    if !reads_folder_first(&report.main_config) {
        return Some(
            "/etc/ssh/sshd_config ne lit pas le dossier sshd_config.d avant ses propres réglages. Ce que le panel y \
             écrirait resterait sans effet. Mets « Include /etc/ssh/sshd_config.d/*.conf » en première ligne, \
             puis recharge cette page.",
        );
    }

    None
}

/// Whether the main file includes the folder before it sets anything that the panel sets.
fn reads_folder_first(config: &str) -> bool {
    for line in config.lines() {
        // sshd accepts `Name value`, `Name=value` and `Name "value"`.
        let mut words = line
            .split(|character: char| character.is_whitespace() || character == '=' || character == '"')
            .filter(|word| !word.is_empty());
        let Some(name) = words.next().map(str::to_ascii_lowercase) else {
            continue;
        };

        match name.as_str() {
            "include" => {
                let is_folder = words
                    .take_while(|word| !word.starts_with('#'))
                    .any(|path| path.strip_prefix("/etc/ssh/").unwrap_or(path) == "sshd_config.d/*.conf");

                if is_folder {
                    return true;
                }
            }
            "match" => return false,
            name if SETTINGS.contains(&name) => return false,
            _ => {}
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUTPUT: &str = include_str!("../../../tests/fixtures/ssh-access-output.txt");

    #[test]
    fn the_folder_must_be_read_before_the_settings() {
        assert!(reads_folder_first(&Report::parse(OUTPUT).unwrap().main_config));
        assert!(reads_folder_first(
            "Port 22\ninclude \"sshd_config.d/*.conf\"\nPasswordAuthentication no\n"
        ));
        assert!(reads_folder_first(
            "Include=/etc/ssh/other.conf /etc/ssh/sshd_config.d/*.conf"
        ));

        for config in [
            "",
            "PasswordAuthentication no\n",
            "PermitRootLogin=yes\nInclude /etc/ssh/sshd_config.d/*.conf\n",
            "Match User deploy\nInclude /etc/ssh/sshd_config.d/*.conf\n",
            "#Include /etc/ssh/sshd_config.d/*.conf\n",
            "Include /etc/ssh/elsewhere/*.conf\n",
        ] {
            assert!(!reads_folder_first(config), "{config}");
        }
    }

    #[test]
    fn refusing_passwords_also_closes_the_way_of_pam() {
        let rules = SignInRules {
            passwords: PasswordRule::Refused,
            root: RootRule::KeyOnly,
        };

        assert!(rules.file(false).ends_with(
            "\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n"
        ));
        assert!(rules.file(true).contains("\nChallengeResponseAuthentication no\n"));
    }

    #[test]
    fn every_account_is_checked_after_the_change() {
        let report = Report::parse(OUTPUT).unwrap();
        let rules = SignInRules {
            passwords: PasswordRule::Refused,
            root: RootRule::Refused,
        };
        let change = rules.change(&report, Some(("deploy", "10.0.2.2".parse().unwrap())));

        for check in [
            "expect 'root' '198.51.100.1' 'passwordauthentication no' 'kbdinteractiveauthentication no' 'permitrootlogin no'",
            "expect 'nina' '198.51.100.1' 'passwordauthentication no' 'kbdinteractiveauthentication no'",
            "expect 'deploy' '10.0.2.2' 'pubkeyauthentication yes'",
        ] {
            assert!(change.apply.contains(check), "{check}");
        }

        assert!(!change.apply.contains("restart"));
    }
}
