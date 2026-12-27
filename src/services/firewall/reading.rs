//! What a server says about its firewall, in one command that changes nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::models::Server;
use crate::services::firewall::rules::{self, Rule};
use crate::services::server_commander;
use crate::support::posix;

/// Run as root by `sh`. sudo hides $SSH_CONNECTION, so it comes as an argument.
const SCRIPT: &str = r#"PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
export LC_ALL=C
section() { printf '\n=== %s\n' "$1"; }
has() { command -v "$1" >/dev/null 2>&1; }
section user
id -u
section connection
printf '%s\n' "$1"
section sshd
sshd -T 2>/dev/null | grep -i '^port '
section packages
has apt-get && echo apt
dpkg-query -W -f '${Package} ${Status}\n' iptables-persistent netfilter-persistent 2>/dev/null | grep ' installed$'
if has ss; then
    section listeners
    ss -Htulnp 2>/dev/null
fi
if pidof dockerd >/dev/null 2>&1; then
    section docker
    timeout 5 docker ps --format '{{.Ports}}' 2>/dev/null
fi
if has ufw; then
    section ufw
    ufw version 2>/dev/null | head -n 1
    ufw status 2>&1 | head -n 3
    section ufw-defaults
    grep -E '^(IPV6|DEFAULT_(INPUT|OUTPUT)_POLICY)=' /etc/default/ufw
    if [ -r /etc/ufw/user.rules ]; then
        section ufw-rules
        sed -n 's/^### tuple ### *//p' /etc/ufw/user.rules
        section ufw-rules6
        sed -n 's/^### tuple ### *//p' /etc/ufw/user6.rules
    fi
    section ufw-files
    for file in before.rules before6.rules after.rules after6.rules; do
        diff "/usr/share/ufw/iptables/$file" "/etc/ufw/$file" 2>/dev/null | grep '^[<>] *[^# ]' | sed "s/^/$file /" | head -n 100
    done
    for file in before.init after.init; do
        [ -x "/etc/ufw/$file" ] && echo "$file > /etc/ufw/$file"
    done
fi
if has firewall-cmd && [ "$(firewall-cmd --state 2>&1)" = running ]; then
    section firewalld
    firewall-cmd --version
    zones=$(firewall-cmd --get-active-zones | sed -n 's/^\([^ ][^ ]*\).*/\1/p')
    for zone in ${zones:-$(firewall-cmd --get-default-zone)}; do
        firewall-cmd --zone="$zone" --list-all
    done
fi
# iptables shares its tables with nft and tells the rules of nft wrong: "from these addresses" is lost. Its own
# rules all have a counter, so a chain where one has none was written with nft.
nft_chains() {
    has nft && nft list table "$1" filter 2>/dev/null | awk '
        /^\tchain / { chain = $0; by_nft = 0; next }
        /^\t}/ { if (by_nft) print chain "\n" $0; chain = ""; next }
        chain != "" { chain = chain "\n" $0; if (!/^\t\ttype / && !/counter packets/) by_nft = 1 }'
}
for family in ip ip6; do
    if has "${family}tables"; then
        section "${family}tables"
        chains=
        "${family}tables" -V | grep -q nf_tables && chains=$(nft_chains $family | awk '/^\tchain / { printf " %s ", $2 }')
        "${family}tables" -S 2>/dev/null | awk -v chains="$chains" '$1 != "-A" || !index(chains, " " $2 " ")' | head -n 2000 | grep . || { has nft && nft list table "$family" filter 2>/dev/null | head -n 200; }
    fi
done
if has nft; then
    section nftables
    nft list tables 2>/dev/null | while read -r _ family name; do
        case "$family $name" in
            ip\ filter | ip6\ filter)
                if has iptables; then
                    chains=$(nft_chains "$family" | head -n 200)
                    [ -n "$chains" ] && printf 'table %s filter {\n%s\n}\n' "$family" "$chains"
                    continue
                fi
                ;;
            ip\ nat | ip6\ nat | ip\ mangle | ip6\ mangle | ip\ raw | ip6\ raw | ip\ security | ip6\ security) continue ;;
            *\ f2b-table | *\ firewalld | *\ docker-bridges) continue ;;
        esac
        nft list table "$family" "$name" 2>/dev/null | head -n 200
    done
fi
section end"#;

pub fn command(server: &Server) -> String {
    server_commander::privileged(
        server,
        &format!(r#"sh -c {} sh "$SSH_CONNECTION""#, posix::quote(SCRIPT)),
    )
}

#[derive(Clone, Debug, PartialEq)]
pub struct Reading {
    pub tool: Tool,
    /// None when the server has no `ss` to list them.
    pub listeners: Option<Vec<Listener>>,
    /// The ports that Docker publishes, None when it does not run.
    pub docker: Option<BTreeSet<Endpoint>>,
    pub panel: PanelAccess,
    /// Rules that neither ufw nor firewalld manages.
    pub other_rules: Vec<RawRules>,
    pub has_apt: bool,
    /// iptables-persistent, which cannot be installed beside ufw.
    pub persistent_rules: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Tool {
    Ufw(Ufw),
    /// The panel only shows it.
    Firewalld {
        version: String,
        zones: String,
    },
    None,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Ufw {
    pub version: String,
    pub is_active: bool,
    pub incoming: Policy,
    pub outgoing: Policy,
    /// Without IPv6, ufw blocks all of it while it is active.
    pub has_ipv6: bool,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    Allow,
    Deny,
}

/// Lines nobody but their author should touch.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RawRules {
    pub origin: String,
    pub lines: Vec<String>,
}

/// A program waiting on a port, on one address.
#[derive(Clone, Debug, PartialEq)]
pub struct Listener {
    pub endpoint: Endpoint,
    pub programs: Vec<String>,
    pub scope: ListenerScope,
    pub is_ipv4: bool,
    pub is_ipv6: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListenerScope {
    Everywhere,
    /// One address of the server.
    Address(IpAddr),
    Loopback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    pub port: u16,
    pub is_udp: bool,
}

/// The door the panel itself comes through.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PanelAccess {
    /// The ports of the SSH server, as the server sees them. Usually one.
    pub ports: BTreeSet<u16>,
    /// Where the panel comes from, as the server sees it.
    pub address: Option<IpAddr>,
    /// The server calls the panel: no port has to be open.
    pub is_agent: bool,
}

/// None when the script did not run as root.
pub fn parse(output: &str, is_agent: bool) -> Option<Reading> {
    let sections = sections(output);
    let text = |name: &str| sections.get(name).map_or("", String::as_str);

    if text("user").trim() != "0" || !sections.contains_key("end") {
        return None;
    }

    let ufw = parse_ufw(&sections);
    let firewalld = sections.get("firewalld").map(|text| {
        let (version, zones) = text.trim().split_once('\n').unwrap_or((text.trim(), ""));

        Tool::Firewalld {
            version: version.to_owned(),
            zones: zones.trim().to_owned(),
        }
    });
    let mut other_rules = Vec::new();
    let tool = match (ufw, firewalld) {
        (Some((ufw, unknown)), firewalld) if ufw.is_active || firewalld.is_none() => {
            if !unknown.is_empty() {
                other_rules.push(RawRules {
                    origin: "/etc/ufw/user.rules".to_owned(),
                    lines: unknown,
                });
            }
            other_rules.extend(parse_ufw_files(text("ufw-files")));

            Tool::Ufw(ufw)
        }
        (_, Some(firewalld)) => firewalld,
        _ => Tool::None,
    };
    let ufw_sets_policies = matches!(&tool, Tool::Ufw(ufw) if ufw.is_active);

    // firewalld fills the tables of iptables on some versions: all of it is already in its zones.
    if !matches!(tool, Tool::Firewalld { .. }) {
        for (section, origin) in [
            ("iptables", "iptables"),
            ("ip6tables", "ip6tables"),
            ("nftables", "nftables"),
        ] {
            let lines: Vec<_> = text(section)
                .lines()
                .filter(|line| !line.trim().is_empty())
                .filter(|line| section == "nftables" || is_custom(line, ufw_sets_policies))
                .map(str::to_owned)
                .collect();

            if !lines.is_empty() {
                other_rules.push(RawRules {
                    origin: origin.to_owned(),
                    lines,
                });
            }
        }
    }

    let packages = text("packages");

    Some(Reading {
        tool,
        listeners: sections.get("listeners").map(|text| parse_listeners(text)),
        docker: sections.get("docker").map(|text| parse_published(text)),
        panel: parse_panel(text("connection"), text("sshd"), is_agent),
        other_rules,
        has_apt: packages.lines().any(|line| line == "apt"),
        persistent_rules: packages.contains("-persistent "),
    })
}

fn sections(output: &str) -> BTreeMap<&str, String> {
    let mut sections: BTreeMap<&str, String> = BTreeMap::new();
    let mut current = None;

    for line in output.lines() {
        if let Some(name) = line.strip_prefix("=== ") {
            current = Some(name);
            sections.entry(name).or_default();
        } else if let Some(text) = current.and_then(|name| sections.get_mut(name)) {
            text.push_str(line);
            text.push('\n');
        }
    }

    sections
}

/// None when ufw is not there, or keeps its rules where the panel does not know.
fn parse_ufw(sections: &BTreeMap<&str, String>) -> Option<(Ufw, Vec<String>)> {
    let state = sections.get("ufw")?;
    let (rules, unknown) = rules::parse_rules(sections.get("ufw-rules")?, sections.get("ufw-rules6")?);
    let defaults = sections.get("ufw-defaults").map_or("", String::as_str);
    let default = |name: &str| {
        defaults
            .lines()
            .filter_map(|line| line.split_once('='))
            .rfind(|(key, _)| *key == name)
            .map(|(_, value)| value.trim().trim_matches(['"', '\'']).to_lowercase())
            .unwrap_or_default()
    };
    let policy = |name: &str| {
        if default(name) == "accept" {
            Policy::Allow
        } else {
            Policy::Deny
        }
    };

    Some((
        Ufw {
            version: state
                .lines()
                .find_map(|line| line.strip_prefix("ufw "))
                .unwrap_or_default()
                .trim()
                .to_owned(),
            is_active: state.lines().any(|line| line.trim() == "Status: active"),
            incoming: policy("DEFAULT_INPUT_POLICY"),
            outgoing: policy("DEFAULT_OUTPUT_POLICY"),
            has_ipv6: default("IPV6") == "yes",
            rules,
        },
        unknown,
    ))
}

/// What was added to the files of ufw, or taken from them, since it was installed: "before.rules > -A …".
fn parse_ufw_files(text: &str) -> Vec<RawRules> {
    let mut files: Vec<RawRules> = Vec::new();

    for line in text.lines() {
        let Some((file, change)) = line.split_once(' ') else {
            continue;
        };
        let origin = format!("/etc/ufw/{file}");
        let change = match change.split_once(' ') {
            Some((">", _)) if file.ends_with(".init") => "script lancé avec ufw".to_owned(),
            Some((">", added)) => added.trim().to_owned(),
            Some(("<", removed)) => format!("(retirée) {}", removed.trim()),
            _ => continue,
        };

        match files.iter_mut().find(|rules| rules.origin == origin) {
            Some(rules) => rules.lines.push(change),
            None => files.push(RawRules {
                origin,
                lines: vec![change],
            }),
        }
    }

    files
}

/// Whether a line of `iptables -S` was written by somebody, and not by ufw, Docker or fail2ban.
fn is_custom(line: &str, ufw_sets_policies: bool) -> bool {
    static MANAGED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?x)
            ^-N\ |
            \ (ufw6?-|f2b-|DOCKER(-(FORWARD|BRIDGE|CT|INTERNAL|INGRESS|ISOLATION-STAGE-[12]))?(\ |$))|
            ^-A\ (DOCKER-USER\ -j\ RETURN$|FORWARD\ -j\ DOCKER-USER$|FORWARD\ .*-[io]\ (docker0|br-[0-9a-f]{12}|docker_gwbridge)\ )
        ")
        .expect("the pattern is valid")
    });

    if line.starts_with("-P ") {
        // Docker closes the way through the server by itself.
        return !ufw_sets_policies && !line.ends_with(" ACCEPT") && line != "-P FORWARD DROP";
    }

    !MANAGED.is_match(line)
}

fn parse_panel(connection: &str, sshd: &str, is_agent: bool) -> PanelAccess {
    if is_agent {
        return PanelAccess {
            ports: ssh_ports(sshd),
            address: None,
            is_agent,
        };
    }

    // "203.0.113.4 51234 10.0.0.5 22": the panel, then the server.
    match connection.split_whitespace().collect::<Vec<_>>()[..] {
        [address, _, _, port] => PanelAccess {
            ports: port.parse().map_or_else(|_| ssh_ports(sshd), |port| [port].into()),
            address: address.parse().ok().map(|address: IpAddr| address.to_canonical()),
            is_agent,
        },
        _ => PanelAccess {
            ports: ssh_ports(sshd),
            address: None,
            is_agent,
        },
    }
}

fn ssh_ports(sshd: &str) -> BTreeSet<u16> {
    sshd.lines()
        .filter_map(|line| line.split_whitespace().nth(1)?.parse().ok())
        .collect()
}

/// Read `ss -Htulnp`, one line for each address a program waits on.
fn parse_listeners(text: &str) -> Vec<Listener> {
    let mut listeners: Vec<Listener> = Vec::new();

    for listener in text.lines().filter_map(parse_listener) {
        let known = listeners
            .iter_mut()
            .find(|other| other.endpoint == listener.endpoint && other.scope == listener.scope);

        match known {
            Some(known) => {
                known.is_ipv4 |= listener.is_ipv4;
                known.is_ipv6 |= listener.is_ipv6;
                for program in listener.programs {
                    if !known.programs.contains(&program) {
                        known.programs.push(program);
                    }
                }
            }
            None => listeners.push(listener),
        }
    }

    listeners.sort_by_key(|listener| listener.endpoint);

    listeners
}

fn parse_listener(line: &str) -> Option<Listener> {
    static PROGRAM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"\("([^"]*)",pid="#).expect("the pattern is valid"));

    let columns: Vec<&str> = line.split_whitespace().collect();
    let is_udp = match *columns.first()? {
        "tcp" => false,
        "udp" => true,
        _ => return None,
    };
    let (address, port) = columns.get(4)?.rsplit_once(':')?;
    // "127.0.0.53%lo" and "[fe80::1]%eth0" also name an interface.
    let address = address.split('%').next()?.trim_matches(['[', ']']);
    // A socket on "*" answers both families.
    let address: Option<IpAddr> = if address == "*" {
        None
    } else {
        Some(address.parse::<IpAddr>().ok()?)
    };
    let scope = match address.map(|address| address.to_canonical()) {
        None => ListenerScope::Everywhere,
        Some(address) if address.is_unspecified() => ListenerScope::Everywhere,
        Some(address) if address.is_loopback() => ListenerScope::Loopback,
        Some(address) => ListenerScope::Address(address),
    };
    let mut programs: Vec<String> = Vec::new();

    for program in PROGRAM.captures_iter(line) {
        let program = program[1].to_owned();

        if !programs.contains(&program) {
            programs.push(program);
        }
    }

    Some(Listener {
        endpoint: Endpoint {
            port: port.parse().ok()?,
            is_udp,
        },
        programs,
        scope,
        is_ipv4: address.is_none_or(|address| address.to_canonical().is_ipv4()),
        is_ipv6: address.is_none_or(|address| address.to_canonical().is_ipv6()),
    })
}

/// Read the ports of `docker ps`: "0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 6379/tcp". The last one is not
/// published, and those on 127.0.0.1 are out of reach.
fn parse_published(text: &str) -> BTreeSet<Endpoint> {
    text.lines()
        .flat_map(|line| line.split(", "))
        .filter_map(|port| {
            let (published, target) = port.trim().split_once("->")?;
            let (address, ports) = published.rsplit_once(':')?;
            let address: IpAddr = address.trim_matches(['[', ']']).parse().ok()?;

            if address.is_loopback() {
                return None;
            }

            let ports: rules::Ports = ports.parse().ok()?;
            let is_udp = target.ends_with("/udp");

            Some((ports.first..=ports.last).map(move |port| Endpoint { port, is_udp }))
        })
        .flatten()
        .collect()
}
