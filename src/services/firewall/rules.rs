//! The rules of ufw: read from its own files, compared, and written back as arguments of its command.

use std::fmt::{self, Display, Formatter};
use std::net::IpAddr;
use std::str::FromStr;

use crate::support::posix;

/// An address or a range of addresses, "203.0.113.4" or "203.0.113.0/24". Host bits are kept as they were
/// written: ufw does so for IPv6, and only finds a rule again under the same name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    pub fn is_ipv6(&self) -> bool {
        self.address.is_ipv6()
    }

    /// Whether it is "0.0.0.0/0" or "::/0", the whole Internet.
    pub fn is_everywhere(&self) -> bool {
        self.prefix == 0
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        self.covers(&Self::from(address))
    }

    /// Whether every address of the other one is in this one.
    pub fn covers(&self, other: &Self) -> bool {
        self.is_ipv6() == other.is_ipv6()
            && self.prefix <= other.prefix
            && masked(self.address, self.prefix) == masked(other.address, self.prefix)
    }

    /// Without its host bits: "203.0.113.4/24" becomes "203.0.113.0/24".
    pub fn normalized(self) -> Self {
        Self {
            address: masked(self.address, self.prefix),
            prefix: self.prefix,
        }
    }

    fn full_length(address: IpAddr) -> u8 {
        if address.is_ipv6() { 128 } else { 32 }
    }
}

fn masked(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);

            IpAddr::V4((u32::from(address) & mask).into())
        }
        IpAddr::V6(address) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);

            IpAddr::V6((u128::from(address) & mask).into())
        }
    }
}

impl From<IpAddr> for Network {
    /// An IPv4 address seen through an IPv6 socket, "::ffff:203.0.113.4", is the IPv4 one.
    fn from(address: IpAddr) -> Self {
        let address = address.to_canonical();

        Self {
            address,
            prefix: Self::full_length(address),
        }
    }
}

/// Why a text is not what was expected. The one who shows it knows the words for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl FromStr for Network {
    type Err = Malformed;

    fn from_str(text: &str) -> Result<Self, Malformed> {
        let Some((address, prefix)) = text.split_once('/') else {
            return text.parse::<IpAddr>().map(Self::from).map_err(|_| Malformed);
        };
        let address: IpAddr = address.parse().map_err(|_| Malformed)?;
        let prefix = u8::try_from(number(prefix)?).map_err(|_| Malformed)?;

        if prefix > Self::full_length(address) {
            return Err(Malformed);
        }

        Ok(Self { address, prefix })
    }
}

impl Display for Network {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        if self.prefix == Self::full_length(self.address) {
            write!(formatter, "{}", self.address)
        } else {
            write!(formatter, "{}/{}", self.address, self.prefix)
        }
    }
}

/// One port, or several in a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ports {
    pub first: u16,
    pub last: u16,
}

impl Ports {
    pub fn is_range(self) -> bool {
        self.first != self.last
    }

    pub fn contains(self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }
}

impl From<u16> for Ports {
    fn from(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }
}

impl FromStr for Ports {
    type Err = Malformed;

    /// "8080", "60000:61000" as ufw writes it, or "60000-61000" as people do.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        let (first, last) = text.split_once([':', '-']).unwrap_or((text, text));
        let ports = Self {
            first: number(first)?,
            last: number(last)?,
        };

        if ports.first == 0 || ports.last < ports.first {
            return Err(Malformed);
        }

        Ok(ports)
    }
}

impl Display for Ports {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        if self.is_range() {
            write!(formatter, "{}:{}", self.first, self.last)
        } else {
            write!(formatter, "{}", self.first)
        }
    }
}

/// Digits only: `parse` alone would take "+22".
fn number(text: &str) -> Result<u16, Malformed> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Malformed);
    }

    text.parse().map_err(|_| Malformed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Allow,
    /// Allow, unless the same address comes back too often.
    Limit,
    Deny,
    Reject,
}

impl Action {
    pub fn lets_in(self) -> bool {
        matches!(self, Self::Allow | Self::Limit)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Limit => "limit",
            Self::Deny => "deny",
            Self::Reject => "reject",
        }
    }
}

impl FromStr for Action {
    type Err = Malformed;

    fn from_str(text: &str) -> Result<Self, Malformed> {
        [Self::Allow, Self::Limit, Self::Deny, Self::Reject]
            .into_iter()
            .find(|action| action.name() == text)
            .ok_or(Malformed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    /// "esp", "gre"… which have no ports.
    Other(String),
}

impl Protocol {
    fn name(&self) -> &str {
        match self {
            Self::Any => "any",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Other(name) => name,
        }
    }

    pub fn covers(&self, other: &Self) -> bool {
        *self == Self::Any || self == other
    }
}

impl From<&str> for Protocol {
    fn from(name: &str) -> Self {
        match name {
            "any" => Self::Any,
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            name => Self::Other(name.to_owned()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

/// A rule of ufw. The IPv4 and IPv6 twins that ufw makes of a rule for every address are one rule here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub action: Action,
    /// "log" or "log-all".
    logging: Option<String>,
    is_routed: bool,
    direction: Direction,
    interface_in: Option<String>,
    interface_out: Option<String>,
    pub protocol: Protocol,
    /// Every port when it is empty.
    pub ports: Vec<Ports>,
    /// None is every address, for the source as well.
    destination: Option<Network>,
    source_ports: Vec<Ports>,
    pub source: Option<Network>,
    /// The name of a profile of ufw, "Nginx Full", from which the ports come.
    pub application: Option<String>,
    source_application: Option<String>,
    pub comment: Option<String>,
    pub is_ipv4: bool,
    pub is_ipv6: bool,
}

impl Rule {
    pub fn incoming(action: Action, protocol: Protocol, ports: Option<Ports>, source: Option<Network>) -> Self {
        Self {
            action,
            logging: None,
            is_routed: false,
            direction: Direction::In,
            interface_in: None,
            interface_out: None,
            protocol,
            ports: ports.into_iter().collect(),
            destination: None,
            source_ports: Vec::new(),
            source,
            application: None,
            source_application: None,
            comment: None,
            is_ipv4: source.is_none_or(|source| !source.is_ipv6()),
            is_ipv6: source.is_none_or(|source| source.is_ipv6()),
        }
    }

    /// ufw stores the comment between quotes and refuses those that hold one.
    pub fn with_comment(mut self, comment: Option<&str>) -> Self {
        self.comment = comment
            .map(|comment| comment.trim().replace('\'', "’"))
            .filter(|comment| !comment.is_empty());

        self
    }

    /// Whether the panel can say all of it in its table: who may reach which ports. The others name an
    /// interface, an address of the server, the way out or a network behind.
    pub fn is_simple(&self) -> bool {
        self.is_incoming()
            && self.interface_in.is_none()
            && self.destination.is_none()
            && self.source_ports.is_empty()
            && self.source_application.is_none()
            && !matches!(self.protocol, Protocol::Other(_))
    }

    /// Whether it is about what reaches the server itself.
    pub fn is_incoming(&self) -> bool {
        !self.is_routed && self.direction == Direction::In
    }

    /// Whether it blocks an address, whatever it asks for.
    pub fn blocks_address(&self) -> bool {
        self.is_simple()
            && !self.action.lets_in()
            && self.source.is_some()
            && self.ports.is_empty()
            && self.protocol == Protocol::Any
    }

    pub fn covers_port(&self, port: u16, protocol: &Protocol) -> bool {
        self.protocol.covers(protocol) && (self.ports.is_empty() || self.ports.iter().any(|ports| ports.contains(port)))
    }

    pub fn is_for(&self, ipv6: bool) -> bool {
        if ipv6 { self.is_ipv6 } else { self.is_ipv4 }
    }

    /// What ufw calls the same rule, whatever its action, its logging and its comment: it keeps a single one.
    pub fn is_twin_of(&self, other: &Self) -> bool {
        self.target() == other.target()
    }

    /// The rule in the words of ufw, to be shown. It also names the rule: two rules never share it, except
    /// those of a same profile, which ufw only removes together.
    pub fn name(&self) -> String {
        self.words()
            .into_iter()
            .map(|word| if word.contains(' ') { posix::quote(&word) } else { word })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The same for a shell, every word quoted, and with the comment.
    pub fn arguments(&self) -> String {
        let mut words = self.words();

        if let Some(comment) = &self.comment {
            words.extend(["comment".to_owned(), comment.clone()]);
        }

        quoted(&words)
    }

    fn words(&self) -> Vec<String> {
        let mut words = Vec::new();

        if self.is_routed {
            words.push("route".to_owned());
        }

        words.push(self.action.name().to_owned());

        if self.is_routed || self.direction == Direction::In {
            if let Some(interface) = &self.interface_in {
                words.extend(["in", "on", interface].map(str::to_owned));
            }
        } else {
            words.push("out".to_owned());
        }

        if let Some(interface) = &self.interface_out {
            if self.is_routed {
                words.push("out".to_owned());
            }

            words.extend(["on", interface].map(str::to_owned));
        }

        words.extend(self.logging.clone());
        words.extend(self.target_words());

        words
    }

    fn target(&self) -> (bool, Direction, &Option<String>, &Option<String>, Vec<String>) {
        (
            self.is_routed,
            self.direction,
            &self.interface_in,
            &self.interface_out,
            self.target_words(),
        )
    }

    fn target_words(&self) -> Vec<String> {
        let mut words = Vec::new();
        let has_profile = self.application.is_some() || self.source_application.is_some();

        // The profile already says which protocol, and ufw refuses to hear it twice.
        if self.protocol != Protocol::Any && !has_profile {
            words.extend(["proto", self.protocol.name()].map(str::to_owned));
        }

        for (side, address, ports, application) in [
            ("from", self.source, &self.source_ports, &self.source_application),
            ("to", self.destination, &self.ports, &self.application),
        ] {
            words.push(side.to_owned());
            words.push(address.map_or_else(|| "any".to_owned(), |address| address.to_string()));

            if let Some(application) = application {
                words.extend(["app".to_owned(), application.clone()]);
            } else if !ports.is_empty() {
                let ports: Vec<_> = ports.iter().map(Ports::to_string).collect();

                words.extend(["port".to_owned(), ports.join(",")]);
            }
        }

        words
    }

    /// Read a line of user.rules, after "### tuple ###":
    /// "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in comment=5353". The panel shows what it cannot read as it is.
    fn parse(line: &str, ipv6: bool) -> Result<Self, Malformed> {
        let (line, comment) = match line.split_once(" comment=") {
            Some((line, comment)) => (line, Some(decoded(comment.trim()).ok_or(Malformed)?)),
            None => (line, None),
        };
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (action, protocol, port, destination, source_port, source, profiles, direction) = match fields[..] {
            [a, b, c, d, e, f] => (a, b, c, d, e, f, None, "in"),
            [a, b, c, d, e, f, direction] => (a, b, c, d, e, f, None, direction),
            [a, b, c, d, e, f, to, from] => (a, b, c, d, e, f, Some((to, from)), "in"),
            [a, b, c, d, e, f, to, from, direction] => (a, b, c, d, e, f, Some((to, from)), direction),
            _ => return Err(Malformed),
        };
        let (is_routed, action) = match action.strip_prefix("route:") {
            Some(action) => (true, action),
            None => (false, action),
        };
        let (action, logging) = match action.split_once('_') {
            Some((action, logging)) => (action, Some(logging.to_owned())),
            None => (action, None),
        };
        let (mut interface_in, mut interface_out) = (None, None);
        let mut way = None;

        for part in direction.split('!') {
            let (side, interface) = match part.split_once('_') {
                Some((side, interface)) => (side, Some(interface.to_owned())),
                None => (part, None),
            };
            let side = match side {
                "in" => Direction::In,
                "out" => Direction::Out,
                _ => return Err(Malformed),
            };

            match side {
                Direction::In => interface_in = interface,
                Direction::Out => interface_out = interface,
            }
            way.get_or_insert(side);
        }

        let network = |text: &str| -> Result<Option<Network>, Malformed> {
            Ok(Some(text.parse::<Network>()?).filter(|network| !network.is_everywhere()))
        };
        let profile = |name: &str| (name != "-").then(|| name.replace("%20", " "));

        Ok(Self {
            action: action.parse()?,
            logging,
            is_routed,
            direction: way.unwrap_or(Direction::In),
            interface_in,
            interface_out,
            protocol: protocol.into(),
            ports: several_ports(port)?,
            destination: network(destination)?,
            source_ports: several_ports(source_port)?,
            source: network(source)?,
            application: profiles.and_then(|(to, _)| profile(to)),
            source_application: profiles.and_then(|(_, from)| profile(from)),
            comment,
            is_ipv4: !ipv6,
            is_ipv6: ipv6,
        })
    }
}

fn several_ports(text: &str) -> Result<Vec<Ports>, Malformed> {
    if text == "any" {
        return Ok(Vec::new());
    }

    text.split(',').map(str::parse).collect()
}

/// ufw writes the comments in hexadecimal.
fn decoded(text: &str) -> Option<String> {
    let bytes = text
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;

    Some(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn quoted(words: &[String]) -> String {
    words
        .iter()
        .map(|word| posix::quote(word))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Read the rules of both files, in the order ufw applies them, twins together. Also gives the lines that
/// could not be read.
pub fn parse_rules(ipv4: &str, ipv6: &str) -> (Vec<Rule>, Vec<String>) {
    let mut rules: Vec<Rule> = Vec::new();
    let mut unknown = Vec::new();

    for (lines, is_ipv6) in [(ipv4, false), (ipv6, true)] {
        for line in lines.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let Ok(rule) = Rule::parse(line, is_ipv6) else {
                unknown.push(line.to_owned());
                continue;
            };
            let twin = rules
                .iter_mut()
                .find(|other| is_ipv6 && !other.is_ipv6 && other.ports == rule.ports && other.words() == rule.words());

            match twin {
                Some(twin) => twin.is_ipv6 = true,
                None => rules.push(rule),
            }
        }
    }

    (rules, unknown)
}

#[cfg(test)]
mod tests {
    use super::*;

    const IPV4: &str = include_str!("../../../tests/fixtures/ufw-user-rules.txt");
    const IPV6: &str = include_str!("../../../tests/fixtures/ufw-user6-rules.txt");

    #[test]
    fn the_rules_of_a_real_server_are_read_with_their_twins_together() {
        let (rules, unknown) = parse_rules(IPV4, IPV6);
        let names: Vec<_> = rules.iter().map(Rule::name).collect();

        assert_eq!(unknown, Vec::<String>::new());
        assert_eq!(
            names,
            [
                "deny from 198.51.100.0/24 to any",
                "allow proto tcp from any to any port 22",
                "limit proto tcp from any to any port 2222",
                "allow proto tcp from any to any port 80,443",
                "allow from any to any port 8080",
                "allow proto udp from any to any port 60000:61000",
                "allow in on enp0s2 proto tcp from any to any port 9000",
                "route allow in on enp0s2 out on docker0 proto tcp from any to 172.17.0.2 port 80",
                "allow out from any to any port 53",
                "reject proto tcp from any to any port 25",
                "allow from any to any app OpenSSH",
                "allow from any to any app 'Nginx Full'",
                "allow from 10.0.0.0/8 to any",
                "allow proto esp from 192.0.2.1 to any",
                "deny proto tcp from 192.0.2.9 to any port 80",
                "allow log proto tcp from any to any port 8443",
                "allow proto tcp from any to 10.0.2.15 port 7000",
                "allow proto udp from 192.0.2.5 port 123 to any port 124",
                "deny from 2001:db8:bad::1 to any",
                "allow proto tcp from 2001:db8::/32 to any port 5432",
            ]
        );
        assert_eq!(rules[1].comment.as_deref(), Some("SSH, utilisé par le panel"));
        assert!(rules[1].is_ipv4 && rules[1].is_ipv6);
        assert!(!rules[0].is_ipv6 && !rules[18].is_ipv4);

        let special: Vec<_> = rules.iter().filter(|rule| !rule.is_simple()).map(Rule::name).collect();
        assert_eq!(special, [6, 7, 8, 13, 16, 17].map(|index: usize| names[index].clone()));
    }

    #[test]
    fn a_line_that_cannot_be_read_is_kept_as_it_is() {
        for line in [
            "allow tcp",
            "permit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
            "allow tcp 99999 0.0.0.0/0 any 0.0.0.0/0 in",
            "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 sideways",
            "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in comment=é",
        ] {
            assert_eq!(parse_rules(line, ""), (Vec::new(), vec![line.to_owned()]), "{line}");
        }
    }

    #[test]
    fn networks_are_real_ones() {
        for (text, shown) in [
            ("203.0.113.4", "203.0.113.4"),
            ("203.0.113.4/24", "203.0.113.0/24"),
            ("203.0.113.4/32", "203.0.113.4"),
            ("2001:DB8:0:0::5/64", "2001:db8::/64"),
            ("::ffff:203.0.113.4", "203.0.113.4"),
        ] {
            assert_eq!(text.parse::<Network>().unwrap().normalized().to_string(), shown);
        }

        for text in [
            "",
            "any",
            "203.0.113",
            "203.0.113.256",
            "203.0.113.4/33",
            "203.0.113.4/+8",
            "203.0.113.4/",
            "203.0.113.4/24/24",
            "2001:db8::/129",
            "fe80::1%eth0",
            "203.0.113.4; reboot",
            " 203.0.113.4",
            "$(reboot)",
        ] {
            assert_eq!(text.parse::<Network>(), Err(Malformed), "{text}");
        }
    }

    #[test]
    fn a_network_covers_those_inside_it() {
        let network = |text: &str| text.parse::<Network>().unwrap();

        assert!(network("10.0.0.0/8").covers(&network("10.2.0.0/16")));
        assert!(!network("10.2.0.0/16").covers(&network("10.0.0.0/8")));
        assert!(network("0.0.0.0/0").contains("203.0.113.4".parse().unwrap()));
        assert!(!network("0.0.0.0/0").contains("::1".parse().unwrap()));
        assert!(network("203.0.113.0/24").contains("::ffff:203.0.113.9".parse().unwrap()));
        assert!(network("2001:db8::5/64").contains("2001:db8::9".parse().unwrap()));
    }

    #[test]
    fn ports_are_real_ones() {
        for (text, shown) in [("22", "22"), ("60000-61000", "60000:61000"), ("80:80", "80")] {
            assert_eq!(text.parse::<Ports>().unwrap().to_string(), shown);
        }

        for text in [
            "",
            "0",
            "65536",
            "-1",
            "+22",
            "61000:60000",
            "1:2:3",
            "80,443",
            "22; reboot",
            "http",
            "０",
        ] {
            assert_eq!(text.parse::<Ports>(), Err(Malformed), "{text}");
        }
    }

    #[test]
    fn the_words_of_a_rule_cannot_leave_their_quotes() {
        let rule = Rule::incoming(Action::Allow, Protocol::Tcp, Some(8080.into()), None)
            .with_comment(Some(" l'admin $(reboot)\" "));

        assert_eq!(
            rule.arguments(),
            "'allow' 'proto' 'tcp' 'from' 'any' 'to' 'any' 'port' '8080' 'comment' 'l’admin $(reboot)\"'"
        );
    }
}
