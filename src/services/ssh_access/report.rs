//! What `read.sh` found on a server.

use std::net::IpAddr;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use laravel::time::Timestamp;
use laravel::time::civil::DateTime;
use sha2::{Digest, Sha256};

use super::public_key::{AuthorizedKey, KeyLine};
use super::text;

#[derive(Debug, Default)]
pub struct Report {
    pub has_sshd: bool,
    /// Why sshd refuses its own configuration. Nothing is known about the accounts then.
    pub problem: Option<String>,
    /// /etc/ssh/sshd_config.
    pub main_config: String,
    pub accounts: Vec<Account>,
    /// There were too many accounts to read them all.
    pub has_more_accounts: bool,
    /// What applies to the panel when it signs in, from the address it comes from.
    pub panel_rules: Option<Rules>,
    /// The address the panel comes from, as the server sees it. None through an agent.
    pub panel_address: Option<IpAddr>,
    pub sessions: Vec<Session>,
    pub sign_ins: Vec<SignIn>,
    pub fail2ban: Fail2ban,
}

/// An account with a real shell.
#[derive(Debug)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub has_password: bool,
    /// What applies to it from anywhere on the Internet.
    pub rules: Rules,
    /// Where sshd looks for its keys, in order.
    pub files: Vec<KeyFile>,
}

impl Account {
    pub fn keys(&self) -> impl Iterator<Item = &AuthorizedKey> {
        self.files.iter().flat_map(KeyFile::keys)
    }

    pub fn accepts_keys(&self) -> bool {
        self.rules.accepts_key(self.uid)
    }

    pub fn accepts_password(&self) -> bool {
        self.has_password && self.rules.accepts_password(self.uid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    File,
    Absent,
    /// The file or its folder is a symbolic link.
    Link,
    /// Only its beginning was read.
    Large,
}

#[derive(Debug)]
pub struct KeyFile {
    pub path: String,
    pub kind: FileKind,
    content: Vec<u8>,
    /// One per line of the file.
    lines: Vec<KeyLine>,
}

impl KeyFile {
    fn new(kind: FileKind, path: String, content: Vec<u8>) -> Self {
        let lines = content.split(|byte| *byte == b'\n').map(KeyLine::read).collect();

        Self {
            path,
            kind,
            content,
            lines,
        }
    }

    pub fn keys(&self) -> impl Iterator<Item = &AuthorizedKey> {
        self.lines.iter().filter_map(|line| match line {
            KeyLine::Key(key) => Some(key),
            _ => None,
        })
    }

    pub fn unreadable_count(&self) -> usize {
        self.lines.iter().filter(|line| **line == KeyLine::Unreadable).count()
    }

    pub fn is_editable(&self) -> bool {
        matches!(self.kind, FileKind::File | FileKind::Absent)
    }

    /// The numbers of the lines that hold this key, from 1.
    pub fn lines_of(&self, fingerprint: &str) -> Vec<usize> {
        self.lines
            .iter()
            .enumerate()
            .filter(|(_, line)| matches!(line, KeyLine::Key(key) if key.key.fingerprint == fingerprint))
            .map(|(index, _)| index + 1)
            .collect()
    }

    /// The SHA-256 of what was read, as `sha256sum` writes it, or None when there is no file.
    pub fn checksum(&self) -> Option<String> {
        (self.kind != FileKind::Absent).then(|| {
            Sha256::digest(&self.content)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        })
    }
}

/// How root may sign in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RootSignIn {
    #[default]
    Refused,
    /// Only with the keys that are tied to a command.
    ForcedCommands,
    KeyOnly,
    Allowed,
}

/// The lines of `sshd -T` that say who gets in.
#[derive(Clone, Debug, Default)]
pub struct Rules(Vec<(String, String)>);

impl Rules {
    fn parse(output: &str) -> Self {
        Self(
            output
                .lines()
                .filter_map(|line| line.trim().split_once(' '))
                .map(|(name, value)| (name.to_owned(), value.trim().to_owned()))
                .collect(),
        )
    }

    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.0
            .iter()
            .filter(move |(known, _)| known == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| value.as_str())
    }

    fn is_on(&self, name: &str) -> bool {
        self.get(name) == Some("yes")
    }

    pub fn is_known(&self) -> bool {
        !self.0.is_empty()
    }

    /// Whether sshd asks for a password, in one way or the other. PAM asks through the second one.
    pub fn asks_password(&self) -> bool {
        (self.is_on("passwordauthentication") && self.is_enough("password"))
            || (self.asks_through_keyboard() && self.is_enough("keyboard-interactive"))
    }

    fn asks_through_keyboard(&self) -> bool {
        self.is_on("kbdinteractiveauthentication") || self.is_on("challengeresponseauthentication")
    }

    pub fn root_sign_in(&self) -> RootSignIn {
        match self.get("permitrootlogin") {
            Some("yes") => RootSignIn::Allowed,
            Some("without-password" | "prohibit-password") => RootSignIn::KeyOnly,
            Some("forced-commands-only") => RootSignIn::ForcedCommands,
            _ => RootSignIn::Refused,
        }
    }

    /// Whether several proofs are asked for, such as a key and then a code.
    pub fn combines_methods(&self) -> bool {
        self.all("authenticationmethods").any(|methods| methods != "any")
    }

    fn is_enough(&self, method: &str) -> bool {
        !self.combines_methods()
            || self
                .all("authenticationmethods")
                .flat_map(str::split_whitespace)
                .any(|list| list.split(':').next() == Some(method) && !list.contains(','))
    }

    pub fn accepts_key(&self, uid: u32) -> bool {
        self.is_on("pubkeyauthentication")
            && self.is_enough("publickey")
            && (uid != 0 || matches!(self.root_sign_in(), RootSignIn::Allowed | RootSignIn::KeyOnly))
    }

    pub fn accepts_password(&self, uid: u32) -> bool {
        self.asks_password() && (uid != 0 || self.root_sign_in() == RootSignIn::Allowed)
    }

    /// Whether keys may come from elsewhere than the files: a command, or an authority that signs them.
    pub fn has_other_keys(&self) -> bool {
        ["authorizedkeyscommand", "trustedusercakeys"]
            .into_iter()
            .any(|name| self.get(name).is_some_and(|value| value != "none"))
    }

    /// Whether this version of sshd still knows the older name of the keyboard-interactive setting.
    pub fn has_challenge_response(&self) -> bool {
        self.get("challengeresponseauthentication").is_some()
    }
}

/// Somebody who is connected now.
#[derive(Debug, PartialEq)]
pub struct Session {
    pub account: String,
    pub address: String,
    pub since: Option<Timestamp>,
}

/// A sign-in that succeeded, the panel's own left out.
#[derive(Debug, PartialEq)]
pub struct SignIn {
    pub account: String,
    pub address: String,
    pub at: Timestamp,
    /// None when a password opened the account.
    pub fingerprint: Option<String>,
}

#[derive(Debug, Default)]
pub struct Fail2ban {
    pub state: Fail2banState,
    pub bans: Vec<Ban>,
    /// Since fail2ban started.
    pub failure_count: u64,
    pub ban_seconds: Option<i64>,
    /// The program that its ban action calls, when the server does not have it: nothing is really blocked.
    pub missing_tool: Option<&'static str>,
    pub has_firewall_tool: bool,
    pub has_apt: bool,
    pub has_systemd: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fail2banState {
    #[default]
    Missing,
    Stopped,
    /// It runs without watching SSH.
    Idle,
    Watching,
}

#[derive(Debug, PartialEq)]
pub struct Ban {
    pub address: IpAddr,
    pub since: Option<Timestamp>,
    /// None when it never ends, or when fail2ban does not say.
    pub until: Option<Timestamp>,
}

impl Report {
    /// None when the end is missing: a guard must never decide on half an answer.
    pub fn parse(output: &str) -> Option<Self> {
        let mut report = Self::default();
        let mut tools = Vec::new();
        let mut actions = String::new();
        let mut jail = String::new();
        let mut bans = String::new();
        let mut clock_offset = 0;
        let mut is_complete = false;

        for line in output.lines() {
            let words: Vec<&str> = line.trim_end().split(' ').collect();

            match words[..] {
                ["client", address] => report.panel_address = decode_text(address).parse().ok().map(canonical),
                ["clock", now, local] => clock_offset = offset(now, local).unwrap_or(0),
                ["sshd"] => report.has_sshd = true,
                ["problem", problem] => report.problem = Some(text::shown(&decode_text(problem))),
                ["config", config] => report.main_config = decode_text(config),
                ["account", name, uid, password] => report.accounts.push(Account {
                    name: name.to_owned(),
                    uid: uid.parse().ok()?,
                    has_password: password == "set",
                    rules: Rules::default(),
                    files: Vec::new(),
                }),
                ["rules", rules] => report.accounts.last_mut()?.rules = Rules::parse(&decode_text(rules)),
                ["panel-rules", rules] => report.panel_rules = Some(Rules::parse(&decode_text(rules))),
                ["file", kind, path, ref content @ ..] => {
                    let kind = match kind {
                        "file" => FileKind::File,
                        "absent" => FileKind::Absent,
                        "link" => FileKind::Link,
                        _ => FileKind::Large,
                    };
                    let content = content.first().copied().map(decode).unwrap_or_default();

                    report
                        .accounts
                        .last_mut()?
                        .files
                        .push(KeyFile::new(kind, decode_text(path), content));
                }
                ["more"] => report.has_more_accounts = true,
                ["session", since, details] => {
                    report.sessions.extend(read_session(since, &decode_text(details)));
                }
                ["sign-ins", lines] => {
                    report.sign_ins = decode_text(lines).lines().filter_map(read_sign_in).collect();
                }
                ["fail2ban", state] => {
                    report.fail2ban.state = match state {
                        "watching" => Fail2banState::Watching,
                        "idle" => Fail2banState::Idle,
                        "stopped" => Fail2banState::Stopped,
                        _ => Fail2banState::Missing,
                    };
                }
                ["jail", status] => jail = decode_text(status),
                ["bans", list] => bans = decode_text(list),
                ["actions", list] => actions = decode_text(list),
                ["bantime", seconds] => report.fail2ban.ban_seconds = decode_text(seconds).trim().parse().ok(),
                ["tool", tool] => tools.push(tool),
                ["done"] => is_complete = true,
                _ => {}
            }
        }

        report.sessions.sort_by_key(|session| std::cmp::Reverse(session.since));
        report.fail2ban.failure_count = jail_value(&jail, "Total failed:")
            .and_then(|count| count.parse().ok())
            .unwrap_or(0);
        report.fail2ban.bans = read_bans(&bans, &jail, clock_offset);
        report.fail2ban.missing_tool = [("nftables", "nft"), ("iptables", "iptables")]
            .into_iter()
            .find(|(action, tool)| {
                !tools.contains(tool)
                    && actions
                        .lines()
                        .any(|line| !line.contains(' ') && line.starts_with(action))
            })
            .map(|(package, _)| package);
        report.fail2ban.has_firewall_tool = tools.contains(&"nft") || tools.contains(&"iptables");
        report.fail2ban.has_apt = tools.contains(&"apt-get");
        report.fail2ban.has_systemd = tools.contains(&"systemd");

        is_complete.then_some(report)
    }

    pub fn account(&self, name: &str) -> Option<&Account> {
        self.accounts.iter().find(|account| account.name == name)
    }

    /// The ports sshd listens on. They do not depend on the account.
    pub fn ports(&self) -> Vec<u16> {
        self.accounts
            .first()
            .map(|account| {
                account
                    .rules
                    .all("port")
                    .filter_map(|port| port.parse::<u16>().ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The name of a key, wherever it is known.
    pub fn key_name(&self, fingerprint: &str) -> Option<&str> {
        self.accounts
            .iter()
            .flat_map(Account::keys)
            .find(|key| key.key.fingerprint == fingerprint)
            .map(|key| key.name.as_str())
            .filter(|name| !name.is_empty())
    }
}

/// The same address, whether it came through an IPv6 socket or not.
pub fn canonical(address: IpAddr) -> IpAddr {
    address.to_canonical()
}

fn decode(encoded: &str) -> Vec<u8> {
    BASE64_STANDARD.decode(encoded).unwrap_or_default()
}

fn decode_text(encoded: &str) -> String {
    String::from_utf8_lossy(&decode(encoded)).into_owned()
}

/// How far the local time of the server is from UTC, in seconds.
fn offset(now: &str, local: &str) -> Option<i64> {
    let local: DateTime = local.parse().ok()?;

    Some(as_if_utc(local)? - now.parse::<i64>().ok()?)
}

fn as_if_utc(time: DateTime) -> Option<i64> {
    format!("{time}Z")
        .parse::<Timestamp>()
        .ok()
        .map(|time| time.as_second())
}

/// Read what `loginctl show-session` says.
fn read_session(since: &str, details: &str) -> Option<Session> {
    let value = |name: &str| {
        details
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .map(text::shown)
            .unwrap_or_default()
    };

    // It has ended, but something it started still runs.
    if value("State") == "closing" {
        return None;
    }

    Some(Session {
        account: value("Name"),
        address: value("RemoteHost"),
        since: since
            .parse()
            .ok()
            .filter(|seconds| *seconds > 0)
            .and_then(|seconds| Timestamp::from_second(seconds).ok()),
    })
}

/// Read `1798373391.95 host sshd-session[1127]: Accepted publickey for deploy from 10.0.2.2 port 62883 ssh2: ED25519 SHA256:…`.
fn read_sign_in(line: &str) -> Option<SignIn> {
    let (head, message) = line.split_once("]: Accepted ")?;
    let seconds = head.split('.').next()?.parse().ok()?;
    let words: Vec<&str> = message.split(' ').collect();
    let [_method, "for", account, "from", address, "port", _, ref rest @ ..] = words[..] else {
        return None;
    };

    Some(SignIn {
        account: text::shown(account),
        address: canonical(address.parse().ok()?).to_string(),
        at: Timestamp::from_second(seconds).ok()?,
        fingerprint: rest
            .iter()
            .find(|word| word.starts_with("SHA256:"))
            .map(|word| text::shown(word)),
    })
}

/// What `fail2ban-client status` says after a label.
fn jail_value<'a>(jail: &'a str, label: &str) -> Option<&'a str> {
    jail.lines()
        .find_map(|line| line.split_once(label))
        .map(|(_, value)| value.trim())
}

/// Read `203.0.113.9 \t2026-12-27 12:09:55 + 600 = 2026-12-27 12:19:55`, in the local time of the server.
/// Older versions only give the addresses, in the status of the jail.
fn read_bans(list: &str, jail: &str, clock_offset: i64) -> Vec<Ban> {
    let time = |text: &str| {
        let time: DateTime = text.trim().replace(' ', "T").parse().ok()?;

        Timestamp::from_second(as_if_utc(time)? - clock_offset).ok()
    };
    let mut bans: Vec<Ban> = list
        .lines()
        .filter_map(|line| {
            let (address, times) = line.split_once('\t')?;
            let (since, rest) = times.split_once(" + ")?;
            let (seconds, until) = rest.split_once(" = ")?;

            Some(Ban {
                address: address.trim().parse().ok()?,
                since: time(since),
                until: time(until).filter(|_| !seconds.trim().starts_with('-')),
            })
        })
        .collect();

    if bans.is_empty() {
        bans = jail_value(jail, "Banned IP list:")
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|address| {
                Some(Ban {
                    address: address.parse().ok()?,
                    since: None,
                    until: None,
                })
            })
            .collect();
    }

    bans.sort_by_key(|ban| std::cmp::Reverse(ban.since));

    bans
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Debian 13 with a `Match` block that refuses passwords to `deploy`, two sessions and two bans.
    const OUTPUT: &str = include_str!("../../../tests/fixtures/ssh-access-output.txt");

    fn report() -> Report {
        Report::parse(OUTPUT).unwrap()
    }

    #[test]
    fn accounts_come_with_their_keys_and_what_sshd_applies_to_them() {
        let report = report();
        let names: Vec<_> = report
            .accounts
            .iter()
            .map(|account| (account.name.as_str(), account.uid, account.has_password))
            .collect();

        assert_eq!(
            names,
            [
                ("root", 0, true),
                ("deploy", 1000, false),
                ("nina", 1001, true),
                ("backup2", 1002, false)
            ]
        );
        assert!(report.has_sshd && !report.has_more_accounts);
        assert_eq!(report.ports(), [22]);

        let root = report.account("root").unwrap();
        assert_eq!(root.rules.root_sign_in(), RootSignIn::KeyOnly);
        assert!(root.accepts_keys() && !root.accepts_password() && root.rules.asks_password());

        let deploy = report.account("deploy").unwrap();
        assert!(deploy.accepts_keys());
        assert!(!deploy.rules.asks_password(), "the Match block counts");

        let nina = report.account("nina").unwrap();
        assert!(nina.accepts_password());
        assert_eq!(nina.keys().count(), 0);
        assert_eq!(nina.files[0].kind, FileKind::Absent);
        assert_eq!(nina.files[0].path, "/home/nina/.ssh/authorized_keys");
        assert_eq!(nina.files[0].checksum(), None);
    }

    #[test]
    fn a_file_of_keys_keeps_the_place_of_each_line() {
        let report = report();
        let file = &report.account("deploy").unwrap().files[0];
        let keys: Vec<_> = file
            .keys()
            .map(|key| (key.name.as_str(), key.key.label.as_str(), key.options.is_some()))
            .collect();

        assert_eq!(
            keys,
            [
                ("essai", "ED25519", false),
                ("driolia-panel", "ED25519", false),
                ("laptop de test", "ED25519", false),
                ("ci-deploiement", "RSA 3072", true),
                ("vieille-cle", "RSA 1024", false),
            ]
        );
        assert_eq!(file.unreadable_count(), 1);
        assert_eq!(file.lines_of("SHA256:ESxbv2YUx91ivNqySepSVf+TiOzLF77YaqRmE2l28gE"), [4]);
        assert_eq!(file.checksum().unwrap().len(), 64);
    }

    #[test]
    fn sessions_and_sign_ins_say_who_and_from_where() {
        let report = report();
        let sessions: Vec<_> = report
            .sessions
            .iter()
            .map(|session| {
                (
                    session.account.as_str(),
                    session.address.as_str(),
                    session.since.is_some(),
                )
            })
            .collect();

        assert_eq!(sessions, [("nina", "10.0.2.2", true), ("deploy", "10.0.2.2", true)]);
        assert_eq!(report.sign_ins.len(), 6);
        assert_eq!(report.sign_ins[2].account, "nina");
        assert_eq!(report.sign_ins[2].fingerprint, None);
        assert_eq!(
            report.key_name(report.sign_ins[3].fingerprint.as_deref().unwrap()),
            Some("laptop de test")
        );
        assert_eq!(report.panel_address, Some("10.0.2.2".parse().unwrap()));
    }

    #[test]
    fn bans_are_read_with_their_end_and_what_is_missing_to_enforce_them() {
        let fail2ban = report().fail2ban;

        assert_eq!(fail2ban.state, Fail2banState::Watching);
        assert_eq!(fail2ban.failure_count, 2);
        assert_eq!(fail2ban.ban_seconds, Some(600));
        assert_eq!(fail2ban.missing_tool, Some("nftables"), "the server has no `nft`");
        assert_eq!(fail2ban.bans.len(), 2);

        let ban = &fail2ban.bans[0];
        assert_eq!(ban.address, "203.0.113.9".parse::<IpAddr>().unwrap());
        assert_eq!(ban.until.unwrap().as_second() - ban.since.unwrap().as_second(), 600);
        assert_eq!(ban.since.unwrap().to_string(), "2026-12-27T12:09:55Z");
    }

    #[test]
    fn bans_are_in_the_local_time_of_the_server_and_may_never_end() {
        let list = "203.0.113.9 \t2026-12-27 14:09:55 + -1 = 9999-12-31 23:59:59\n";
        let bans = read_bans(list, "", offset("1798373395", "2026-12-27T14:09:55").unwrap());

        assert_eq!(bans[0].since.unwrap().as_second(), 1_798_373_395);
        assert_eq!(bans[0].until, None);

        let older = read_bans("", "   `- Banned IP list:\t203.0.113.9 2001:db8::7", 0);
        assert_eq!(older.len(), 2);
    }

    #[test]
    fn half_an_answer_is_no_answer() {
        assert!(Report::parse(OUTPUT.strip_suffix("done\n").unwrap()).is_none());
        assert!(Report::parse("").is_none());
        assert!(Report::parse("sudo: a password is required").is_none());
    }

    #[test]
    fn a_forged_line_of_the_journal_is_ignored() {
        for line in [
            "",
            "1798373392.1 essai sshd[1]: Accepted password for",
            "1798373392.1 essai sshd[1]: Accepted password for nina from <script> port 1 ssh2",
            "x essai sshd[1]: Accepted password for nina from 10.0.2.2 port 1 ssh2",
        ] {
            assert_eq!(read_sign_in(line), None, "{line}");
        }
    }

    #[test]
    fn several_proofs_are_not_a_password_alone() {
        let rules = |methods: &str| {
            Rules::parse(&format!(
                "permitrootlogin yes\npubkeyauthentication yes\npasswordauthentication yes\n\
                 kbdinteractiveauthentication no\nauthenticationmethods {methods}\n"
            ))
        };

        assert!(rules("any").asks_password());
        assert!(rules("publickey password").asks_password());
        assert!(!rules("publickey,password").asks_password());
        assert!(!rules("publickey,password").accepts_key(0));
        assert!(!rules("publickey,keyboard-interactive:pam").asks_password());
        assert!(rules("publickey").accepts_key(0) && !rules("publickey").asks_password());
    }
}
