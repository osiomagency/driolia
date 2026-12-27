//! Reads what `audit.sh` printed. All of it comes from a server that may be in the wrong hands: what does not
//! look as expected is left out, and nothing is kept longer than it needs to be.

use std::collections::BTreeMap;

use laravel::time::civil::Date;

use crate::models::{
    FileRights, Firewall, Guard, OpenPort, PendingFixes, PendingReboot, Reach, SecurityFacts, SensitiveService,
    SshFacts, Support, WeakKey,
};
use crate::monitoring::probe_report::ProbeReport;
use crate::services::security_audit::nft_filter::NftFilter;
use crate::services::security_audit::packet_filter::{PacketFilter, names_port};
use crate::services::security_audit::sensitive_services;
use crate::support::posix;

const SCRIPT: &str = include_str!("audit.sh");

const MAX_ITEMS: usize = 50;
const MAX_PACKAGES: usize = 300;

/// When the last security updates came or will come, for the servers that do not say it themselves.
/// From https://debian.pages.debian.net/distro-info-data/, long term support included for Debian.
const LAST_UPDATES: [(&str, &str, &str); 10] = [
    ("debian", "10", "2024-06-30"),
    ("debian", "11", "2026-08-31"),
    ("debian", "12", "2028-06-30"),
    ("debian", "13", "2030-06-30"),
    ("ubuntu", "18.04", "2023-05-31"),
    ("ubuntu", "20.04", "2025-05-29"),
    ("ubuntu", "22.04", "2027-06-01"),
    ("ubuntu", "24.04", "2029-05-31"),
    ("ubuntu", "25.10", "2026-07-09"),
    ("ubuntu", "26.04", "2031-05-29"),
];

/// The names firewalld gives to the services of `sensitive_services`.
const FIREWALLD_SERVICES: [(&str, i64); 14] = [
    ("elasticsearch", 9200),
    ("etcd-client", 2379),
    ("ftp", 21),
    ("influxdb", 8086),
    ("memcache", 11211),
    ("mongodb", 27017),
    ("mysql", 3306),
    ("nfs", 2049),
    ("postgresql", 5432),
    ("redis", 6379),
    ("rpc-bind", 111),
    ("rsyncd", 873),
    ("samba", 445),
    ("vnc-server", 5900),
];

/// One command that reads everything, as root when the account of the panel may become root. The script goes
/// through the standard input of sudo, which writes command lines to the logs of the server.
pub fn command() -> String {
    posix::script(&format!(
        r#"audit={}
if [ "$(id -u)" != 0 ] && sudo -n true </dev/null >/dev/null 2>&1; then
    printf '%s\n' "$audit" | sudo -n sh
else
    printf '%s\n' "$audit" | sh
fi
"#,
        posix::quote(&format!("{{\n{SCRIPT}\n}} </dev/null"))
    ))
}

/// None when the output was cut or comes from something else. `previous` says since when the updates wait.
pub fn read(output: &str, previous: Option<&SecurityFacts>, now: i64) -> Option<SecurityFacts> {
    let report = Report::parse(output);

    if !report.has("end") || !report.has("server") {
        return None;
    }

    let as_root = report.is_set("server", "root");
    let inventory = ProbeReport::parse(output).inventory();
    let filters = Filters::read(&report, as_root);
    let ssh = report.ssh();

    Some(SecurityFacts {
        as_root,
        weak_keys: as_root.then(|| report.weak_keys()),
        host_keys: report.file_rights("host_keys"),
        files: report.file_rights("files"),
        open_accounts: report
            .has("passwords")
            .then(|| report.accounts_with("passwords", "empty")),
        other_roots: report.has("roots").then(|| names(report.lines("roots"))),
        free_sudoers: report.has("sudo").then(|| names(report.lines("sudo"))),
        services: report.told_its_ports(&inventory.ports).then(|| {
            let ports = inventory
                .ports
                .iter()
                .map(|port| (port.address.as_str(), port.port, port.process.as_str()));

            exposed_services(&report, ports, &filters)
        }),
        firewall: filters.summary(&report, as_root),
        guard: report.guard(as_root),
        updates: report.has("updates_apt").then(|| {
            let known = previous.and_then(|facts| facts.updates.as_ref());

            PendingFixes {
                packages: inventory
                    .updates
                    .iter()
                    .flatten()
                    .filter(|update| update.security && is_package(&update.name))
                    .take(MAX_PACKAGES)
                    .map(|update| {
                        let since = known.and_then(|known| known.packages.get(&update.name)).copied();

                        (update.name.clone(), since.unwrap_or(now))
                    })
                    .collect(),
                index_age: report.number("apt", "index_age"),
            }
        }),
        reboot: report.reboot(),
        installs_fixes_alone: report.has("apt").then(|| report.installs_fixes_alone()),
        support: report.support(),
        ssh,
    })
}

/// The lines of the script, by section. A section may come several times.
struct Report<'a>(Vec<(&'a str, Vec<&'a str>)>);

impl<'a> Report<'a> {
    fn parse(output: &'a str) -> Self {
        let mut sections: Vec<(&str, Vec<&str>)> = Vec::new();

        for line in output.lines() {
            if let Some(name) = line.strip_prefix("@@") {
                sections.push((name, Vec::new()));
            } else if let Some((_, lines)) = sections.last_mut()
                && !line.trim().is_empty()
            {
                lines.push(line.trim());
            }
        }

        Self(sections)
    }

    fn has(&self, section: &str) -> bool {
        self.0.iter().any(|(name, _)| *name == section)
    }

    /// Whether the open ports are known: an empty list, or one that nobody understands, does not mean that all is closed.
    fn told_its_ports(&self, understood: &[OpenPort]) -> bool {
        let mut lines = self.lines("ports").chain(self.lines("ports_netstat")).peekable();

        lines.peek().is_some() && (!understood.is_empty() || !lines.any(|line| line.contains("LISTEN")))
    }

    fn each(&self, section: &'static str) -> impl Iterator<Item = &[&'a str]> {
        self.0
            .iter()
            .filter(move |(name, _)| *name == section)
            .map(|(_, lines)| lines.as_slice())
    }

    fn lines(&self, section: &'static str) -> impl Iterator<Item = &'a str> {
        self.each(section).flatten().copied()
    }

    /// Every value of a key, in the "key=value" lines of a section.
    fn values(&self, section: &'static str, key: &'static str) -> impl Iterator<Item = &'a str> {
        self.lines(section)
            .filter_map(move |line| line.strip_prefix(key)?.strip_prefix('='))
            .filter(|value| !value.is_empty())
    }

    fn value(&self, section: &'static str, key: &'static str) -> &'a str {
        self.values(section, key).next().unwrap_or_default()
    }

    fn number(&self, section: &'static str, key: &'static str) -> Option<i64> {
        self.value(section, key).parse().ok()
    }

    fn is_set(&self, section: &'static str, key: &'static str) -> bool {
        self.value(section, key) == "1"
    }

    fn accounts_with(&self, section: &'static str, state: &str) -> Vec<String> {
        names(self.lines(section).filter_map(|line| {
            let (found, name) = line.split_once('|')?;

            (found == state).then_some(name)
        }))
    }

    fn file_rights(&self, section: &'static str) -> Vec<FileRights> {
        self.lines(section)
            .filter_map(|line| {
                let [mode, owner, group, path] = line.splitn(4, '|').collect::<Vec<_>>()[..] else {
                    return None;
                };

                i64::from_str_radix(mode, 8).ok()?;

                Some(FileRights {
                    path: clean(path),
                    mode: mode.to_owned(),
                    owner: clean(owner),
                    group: clean(group),
                })
            })
            .take(MAX_ITEMS)
            .collect()
    }

    fn weak_keys(&self) -> Vec<WeakKey> {
        self.lines("weak_keys")
            .filter_map(|line| {
                let [kind, bits, account, comment] = line.splitn(4, '|').collect::<Vec<_>>()[..] else {
                    return None;
                };

                Some(WeakKey {
                    kind: clean(kind),
                    bits: bits.parse().ok()?,
                    account: clean(account),
                    comment: clean(comment),
                })
            })
            .take(MAX_ITEMS)
            .collect()
    }

    fn ssh(&self) -> Option<SshFacts> {
        if self.is_set("server", "no_ssh") {
            return Some(SshFacts {
                password_accounts: Some(Vec::new()),
                ..SshFacts::default()
            });
        }

        let general = SshSettings::read(self.each("sshd").next()?);
        let accounts: BTreeMap<&str, SshSettings> = self
            .each("sshd_account")
            .filter_map(|lines| {
                let account = lines.first()?.strip_prefix("account=")?;

                (lines.len() > 1).then(|| (account, SshSettings::read(&lines[1..])))
            })
            .collect();
        let lets_in = |account: &str| {
            let settings = accounts.get(account).unwrap_or(&general);

            settings.accepts_passwords() && (account != "root" || settings.root_login == "yes")
        };

        Some(SshFacts {
            is_installed: true,
            accepts_passwords: general.accepts_passwords(),
            accepts_empty_passwords: general.accepts_empty_passwords,
            password_accounts: self.has("passwords").then(|| {
                self.accounts_with("passwords", "set")
                    .into_iter()
                    .filter(|account| lets_in(account))
                    .collect()
            }),
            slows_attempts: general.slows_attempts,
        })
    }

    fn guard(&self, as_root: bool) -> Option<Guard> {
        let jails = self.value("guards", "fail2ban");

        if let Some(name) = [("crowdsec", "CrowdSec"), ("sshguard", "SSHGuard")]
            .into_iter()
            .find_map(|(unit, name)| self.is_set("guards", unit).then_some(name))
        {
            return Some(Guard::Watching(name.to_owned()));
        }

        if jails.contains("ssh") {
            Some(Guard::Watching("fail2ban".to_owned()))
        } else if !as_root && self.is_set("guards", "fail2ban_silent") {
            // Only root may ask it.
            None
        } else if jails.is_empty() {
            Some(Guard::Missing)
        } else {
            Some(Guard::LooksElsewhere)
        }
    }

    fn installs_fixes_alone(&self) -> bool {
        let is_on = |key| !matches!(self.value("apt", key), "" | "0");

        self.is_set("apt", "unattended")
            && is_on("periodic")
            && self.value("apt", "enabled") != "0"
            && !matches!(self.value("apt", "timer"), "disabled" | "masked")
    }

    fn reboot(&self) -> Option<PendingReboot> {
        let running = self.value("reboot", "running");
        let newest = self
            .values("reboot", "kernel")
            .max_by_key(|kernel| version_numbers(kernel));

        if let Some(since) = self.number("reboot", "since") {
            return Some(PendingReboot {
                is_needed: true,
                since: Some(since),
                causes: self
                    .values("reboot", "package")
                    .filter(|package| is_package(package))
                    .map(str::to_owned)
                    .take(MAX_ITEMS)
                    .collect(),
            });
        }

        match newest {
            Some(newest) if version_numbers(newest) > version_numbers(running) => Some(PendingReboot {
                is_needed: true,
                since: None,
                causes: vec![format!("noyau {}", clean(newest))],
            }),
            // Elsewhere nothing says that a library waits for a restart.
            None if !self.is_set("reboot", "apt") => None,
            _ => Some(PendingReboot::default()),
        }
    }

    fn support(&self) -> Option<Support> {
        let (id, version) = (self.value("server", "id"), self.value("server", "version"));
        let id = if id == "raspbian" { "debian" } else { id };

        if id.is_empty() {
            return None;
        }

        let said = self
            .release()
            .or_else(|| self.value("server", "support_end").parse().ok());
        let known = || {
            LAST_UPDATES
                .iter()
                .find(|(system, release, _)| *system == id && *release == version)
                .and_then(|(_, _, date)| date.parse().ok())
        };
        let name = match id {
            "debian" => "Debian".to_owned(),
            _ => clean(self.value("server", "name")),
        };

        Some(Support {
            system: format!("{name} {}", clean(version)).trim().to_owned(),
            ends_on: said.or_else(known),
        })
    }

    /// From the package `distro-info-data`, which Debian and Ubuntu keep up to date.
    fn release(&self) -> Option<Date> {
        let mut lines = self.lines("releases").map(|line| line.split(',').collect::<Vec<_>>());
        let (titles, dates) = (lines.next()?, lines.next()?);
        let date = |title: &str| -> Option<Date> {
            let position = titles.iter().position(|known| *known == title)?;

            dates.get(position)?.parse().ok()
        };

        // Debian goes on for free after the end of the regular support, Ubuntu with a subscription.
        let extended = if self.is_set("server", "ubuntu_pro") {
            date("eol-esm")
        } else {
            date("eol-lts")
        };

        extended.or_else(|| date("eol"))
    }
}

/// The settings that sshd applies, once the files it includes and its defaults are taken into account.
#[derive(Default)]
struct SshSettings {
    accepts_passwords_alone: bool,
    asks_questions: bool,
    uses_pam: bool,
    needs_a_key: bool,
    root_login: String,
    accepts_empty_passwords: bool,
    slows_attempts: bool,
}

impl SshSettings {
    fn read(lines: &[&str]) -> Self {
        let mut settings = Self::default();

        for (name, value) in lines.iter().filter_map(|line| line.split_once(' ')) {
            let is_on = value == "yes";

            match name {
                "passwordauthentication" => settings.accepts_passwords_alone = is_on,
                "kbdinteractiveauthentication" | "challengeresponseauthentication" => settings.asks_questions |= is_on,
                "usepam" => settings.uses_pam = is_on,
                "authenticationmethods" => {
                    settings.needs_a_key = value != "any" && value.split(' ').all(|way| way.contains("publickey"));
                }
                "permitrootlogin" => value.clone_into(&mut settings.root_login),
                "permitemptypasswords" => settings.accepts_empty_passwords = is_on,
                "persourcepenalties" => settings.slows_attempts = value.contains("authfail:"),
                _ => {}
            }
        }

        settings
    }

    fn accepts_passwords(&self) -> bool {
        (self.accepts_passwords_alone || self.asks_questions && self.uses_pam) && !self.needs_a_key
    }
}

/// What stands between a stranger and the ports of the server.
struct Filters {
    ipv4: Option<PacketFilter>,
    ipv6: Option<PacketFilter>,
    zones: Vec<Zone>,
    nft: NftFilter,
    /// What `iptables` shows lets everything in: the rules that count were written with nft.
    is_nft_only: bool,
}

/// A zone of firewalld.
struct Zone {
    accepts_everything: bool,
    ports: String,
    services: Vec<String>,
    has_rich_rules: bool,
}

impl Filters {
    fn read(report: &Report, as_root: bool) -> Self {
        let interface = report.value("network", "interface");
        let filter = |tool| (as_root && report.has(tool)).then(|| PacketFilter::parse(report.lines(tool), interface));
        let zones: Vec<_> = report.each("firewalld").map(Zone::read).collect();
        let (ipv4, ipv6) = (filter("iptables"), filter("ip6tables"));
        let nft = NftFilter::parse(report.lines("nft"));

        Self {
            is_nft_only: zones.is_empty()
                && !ipv4.as_ref().is_some_and(PacketFilter::refuses_by_default)
                && nft.refuses_by_default(false),
            nft,
            ipv4,
            ipv6,
            zones,
        }
    }

    fn summary(&self, report: &Report, as_root: bool) -> Option<Firewall> {
        if !as_root {
            return None;
        }

        let refuses = |filter: &Option<PacketFilter>| filter.as_ref().is_some_and(PacketFilter::refuses_by_default);
        let has_ipv6 = report.values("network", "address").any(|address| address.contains(':'));
        let (name, filters, filters_v6) = if !self.zones.is_empty() {
            let filters = self.zones.iter().all(|zone| !zone.accepts_everything);

            ("firewalld", filters, filters)
        } else if self.is_nft_only {
            ("nftables", true, self.nft.refuses_by_default(true))
        } else {
            let name = if report.is_set("firewalls", "ufw") {
                "ufw"
            } else {
                "iptables"
            };

            (name, refuses(&self.ipv4), refuses(&self.ipv6))
        };

        Some(Firewall {
            name: name.to_owned(),
            filters,
            filters_v6: has_ipv6.then_some(filters_v6),
        })
    }

    fn reach(&self, port: i64, is_ipv6: bool) -> Reach {
        if !self.zones.is_empty() {
            return self
                .zones
                .iter()
                .map(|zone| zone.reach(port))
                .max()
                .unwrap_or(Reach::Unknown);
        }

        if self.is_nft_only && self.nft.refuses_by_default(is_ipv6) {
            return self.nft.reach(port, is_ipv6);
        }

        if self.nft.closes(port, is_ipv6) {
            return Reach::Blocked;
        }

        let filter = if is_ipv6 { &self.ipv6 } else { &self.ipv4 };

        filter.as_ref().map_or(Reach::Unknown, |filter| filter.reach(port))
    }

    fn reach_of_container(&self, port: i64) -> Reach {
        self.ipv4
            .as_ref()
            .map_or(Reach::Unknown, |filter| filter.reach_of_container(port))
    }
}

impl Zone {
    fn read(lines: &[&str]) -> Self {
        let value = |name: &str| {
            lines
                .iter()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
                .unwrap_or_default()
                .trim()
        };

        Self {
            accepts_everything: value("target") == "ACCEPT",
            ports: value("ports").replace(' ', ","),
            services: value("services").split(' ').map(str::to_owned).collect(),
            has_rich_rules: lines.iter().any(|line| line.starts_with("rule ")),
        }
    }

    fn reach(&self, port: i64) -> Reach {
        let is_named = self
            .ports
            .split(',')
            .any(|range| range.strip_suffix("/tcp").is_some_and(|range| names_port(range, port)));
        let is_served = FIREWALLD_SERVICES
            .iter()
            .any(|(name, known)| *known == port && self.services.iter().any(|service| service == name));

        if self.accepts_everything || is_named || is_served {
            Reach::Open
        } else if self.has_rich_rules {
            Reach::Unknown
        } else {
            Reach::Blocked
        }
    }
}

/// The sensitive services that listen on more than the server itself, whether or not a stranger gets to them.
fn exposed_services<'a>(
    report: &Report,
    ports: impl Iterator<Item = (&'a str, i64, &'a str)>,
    filters: &Filters,
) -> Vec<SensitiveService> {
    let own: Vec<_> = report.values("network", "address").collect();
    let mut services: Vec<SensitiveService> = Vec::new();
    let mut add = |found: SensitiveService| match services.iter_mut().find(|known| known.port == found.port) {
        Some(known) => known.reach = known.reach.max(found.reach),
        None => services.push(found),
    };

    for (container, published) in report.lines("docker").filter_map(|line| line.split_once('|')) {
        for (address, port, inner_port) in published.split(", ").flat_map(published_ports) {
            if is_exposed(address, &own) && sensitive_services::find(inner_port).is_some() {
                add(SensitiveService {
                    port,
                    usual_port: inner_port,
                    process: String::new(),
                    container: Some(clean(container)),
                    reach: filters.reach_of_container(inner_port),
                });
            }
        }
    }

    let containers = services_of_containers(report);

    for (address, port, process) in ports {
        let address = address.split('%').next().unwrap_or_default();

        if is_exposed(address, &own) && sensitive_services::find(port).is_some() && !containers.contains(&port) {
            add(SensitiveService {
                port,
                usual_port: port,
                process: clean(process),
                container: None,
                // Listening on every IPv6 address usually means on every IPv4 one too.
                reach: if address.contains(':') && own.iter().any(|address| address.contains(':')) {
                    filters.reach(port, true).max(filters.reach(port, false))
                } else {
                    filters.reach(port, false)
                },
            });
        }
    }

    services.sort_by_key(|service| service.port);
    services.truncate(MAX_ITEMS);

    services
}

/// The ports of the server that Docker listens on for a container.
fn services_of_containers(report: &Report) -> Vec<i64> {
    report
        .lines("docker")
        .filter_map(|line| line.split_once('|'))
        .flat_map(|(_, published)| published.split(", "))
        .flat_map(published_ports)
        .map(|(_, port, _)| port)
        .collect()
}

/// "0.0.0.0:16379->6379/tcp" gives the address, the port of the server and the one of the container.
/// "[::]:9200-9201->9200-9201/tcp" gives as many as there are ports.
fn published_ports(published: &str) -> Vec<(&str, i64, i64)> {
    let parse = || {
        let (outside, inside) = published.trim().strip_suffix("/tcp")?.split_once("->")?;
        let (address, outside) = outside.rsplit_once(':')?;
        let range = |ports: &str| -> Option<(i64, i64)> {
            let (first, last) = ports.split_once('-').unwrap_or((ports, ports));

            Some((first.parse().ok()?, last.parse().ok()?))
        };
        let ((first, last), (inner, _)) = (range(outside)?, range(inside)?);
        let address = address.trim_start_matches('[').trim_end_matches(']');

        Some(
            (first..=last)
                .take(MAX_ITEMS)
                .map(|port| (address, port, inner + port - first))
                .collect(),
        )
    };

    parse().unwrap_or_default()
}

/// Whether what listens on this address may be reached from the Internet: on every address, or on the one that
/// leads there. The other addresses are those of a private network.
fn is_exposed(address: &str, own: &[&str]) -> bool {
    matches!(address, "0.0.0.0" | "::" | "*" | "") || own.contains(&address)
}

/// The numbers a kernel version starts with: "6.8.0-45-generic" gives 6, 8, 0 and 45.
fn version_numbers(version: &str) -> Vec<u64> {
    version
        .split(['.', '-'])
        .map_while(|part| {
            let digits = part
                .find(|character: char| !character.is_ascii_digit())
                .unwrap_or(part.len());

            part[..digits].parse().ok()
        })
        .collect()
}

fn names<'a>(names: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut names: Vec<_> = names
        .map(clean)
        .filter(|name| !name.is_empty())
        .take(MAX_ITEMS)
        .collect();
    names.sort();
    names.dedup();

    names
}

fn is_package(name: &str) -> bool {
    (1..=120).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+-_:".contains(&byte))
}

/// A short text without anything invisible that could disguise it.
fn clean(text: &str) -> String {
    let is_disguise = |character: char| {
        character.is_control()
            || matches!(character, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };

    text.chars()
        .filter(|character| !is_disguise(*character))
        .take(120)
        .collect::<String>()
        .trim()
        .to_owned()
}
