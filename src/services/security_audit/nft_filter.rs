//! Reads a firewall written straight with nft. Its language is rich: only the plain rules are understood, and a
//! chain that holds anything else gives no conclusion about a port.

use crate::models::Reach;
use crate::services::security_audit::packet_filter::names_port;

#[derive(Default)]
pub struct NftFilter {
    chains: Vec<Chain>,
}

/// A chain that every incoming connection goes through.
struct Chain {
    is_ipv4: bool,
    is_ipv6: bool,
    refuses: bool,
    rules: Vec<String>,
}

/// What a rule does with a connection from a stranger.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Effect {
    Nothing,
    Accepts,
    Refuses,
    /// It may refuse it.
    PerhapsRefuses,
    Unknown,
}

impl NftFilter {
    pub fn parse<'a>(lines: impl Iterator<Item = &'a str>) -> Self {
        let mut chains: Vec<Chain> = Vec::new();
        let mut family = "";
        let mut is_incoming = false;

        for line in lines.map(str::trim) {
            if let Some(table) = line.strip_prefix("table ") {
                family = table.split(' ').next().unwrap_or_default();
            } else if line.contains(" hook ") {
                is_incoming = line.starts_with("type filter hook input ") && matches!(family, "ip" | "ip6" | "inet");

                if is_incoming {
                    chains.push(Chain {
                        is_ipv4: family != "ip6",
                        is_ipv6: family != "ip",
                        refuses: line.contains("policy drop"),
                        rules: Vec::new(),
                    });
                }
            } else if line == "}" {
                is_incoming = false;
            } else if is_incoming && let Some(chain) = chains.last_mut() {
                let rule = without_notes(line);

                chain.refuses |= matches!(effect(&rule, 0), Effect::Refuses);
                chain.rules.push(rule);
            }
        }

        Self { chains }
    }

    /// Whether what nobody opened is refused.
    pub fn refuses_by_default(&self, is_ipv6: bool) -> bool {
        self.chains(is_ipv6).any(|chain| chain.refuses)
    }

    /// Only means something when the firewall refuses by default.
    pub fn reach(&self, port: i64, is_ipv6: bool) -> Reach {
        let reaches: Vec<_> = self
            .chains(is_ipv6)
            .filter(|chain| chain.refuses)
            .map(|chain| chain.reach(port))
            .collect();

        // A connection has to get through every one of them.
        reaches.into_iter().min().unwrap_or(Reach::Unknown)
    }

    /// Whether a rule closes this very port, in a firewall that lets the rest through.
    pub fn closes(&self, port: i64, is_ipv6: bool) -> bool {
        self.chains(is_ipv6)
            .flat_map(|chain| &chain.rules)
            .any(|rule| rule.contains("dport") && effect(rule, port) == Effect::Refuses)
    }

    fn chains(&self, is_ipv6: bool) -> impl Iterator<Item = &Chain> {
        self.chains
            .iter()
            .filter(move |chain| if is_ipv6 { chain.is_ipv6 } else { chain.is_ipv4 })
    }
}

impl Chain {
    fn reach(&self, port: i64) -> Reach {
        let mut is_doubtful = false;

        for rule in &self.rules {
            match effect(rule, port) {
                Effect::Nothing => {}
                Effect::PerhapsRefuses => is_doubtful = true,
                Effect::Accepts if !is_doubtful => return Reach::Open,
                Effect::Accepts | Effect::Unknown => return Reach::Unknown,
                Effect::Refuses => return Reach::Blocked,
            }
        }

        Reach::Blocked
    }
}

fn effect(rule: &str, port: i64) -> Effect {
    let (condition, verdict) = rule.rsplit_once(' ').unwrap_or(("", rule));
    // "reject with icmp port-unreachable"
    let (condition, verdict) = rule
        .split_once("reject with ")
        .map_or((condition, verdict), |(condition, _)| (condition.trim(), "reject"));
    let decides = |word: &str| {
        matches!(
            word,
            "accept" | "jump" | "goto" | "queue" | "vmap" | "dnat" | "continue"
        )
    };

    if !matches!(verdict, "accept" | "drop" | "reject") {
        return if rule.split(' ').any(decides) {
            Effect::Unknown
        } else {
            Effect::Nothing
        };
    }

    match (applies(condition, port), verdict) {
        (Some(false), _) => Effect::Nothing,
        (Some(true), "accept") => Effect::Accepts,
        (Some(true), _) => Effect::Refuses,
        (None, "accept") => Effect::Unknown,
        (None, _) => Effect::PerhapsRefuses,
    }
}

/// Whether a stranger who opens this port meets the condition, None when the panel cannot tell.
fn applies(condition: &str, port: i64) -> Option<bool> {
    let mut words = condition.split(' ').filter(|word| !word.is_empty()).peekable();
    let mut fits = Some(true);

    while let Some(subject) = words.next() {
        let subject = match subject {
            "iif" | "iifname" => subject.to_owned(),
            "icmp" | "icmpv6" => return Some(false),
            _ => format!("{subject} {}", words.next()?),
        };
        let mut value = words.next()?.to_owned();

        if value == "{" {
            value.clear();

            loop {
                match words.next()? {
                    "}" => break,
                    word => value.push_str(word),
                }
            }
        }

        let one = match subject.as_str() {
            "iif" | "iifname" if value == "\"lo\"" => Some(false),
            // A new connection is neither of these.
            "ct state" if !value.contains("new") && value.starts_with(|first: char| first.is_ascii_lowercase()) => {
                Some(false)
            }
            "ct state" if value == "new" => Some(true),
            "udp dport" | "udp sport" => Some(false),
            "tcp dport" if is_list_of(&value, |character| character.is_ascii_digit() || character == '-') => {
                Some(names_port(&value, port))
            }
            // Written for somebody in particular. Bounded to addresses: a set or a negation says nothing.
            "ip saddr" | "ip6 saddr"
                if value.starts_with(|first: char| first.is_ascii_hexdigit() || first == ':')
                    && is_list_of(&value, |character| {
                        character.is_ascii_hexdigit() || ".:/-".contains(character)
                    })
                    && !value
                        .split(',')
                        .any(|network| network.ends_with("/0") || network.ends_with("/1") || network.contains('-')) =>
            {
                Some(false)
            }
            "ip protocol" | "ip6 nexthdr" | "meta l4proto"
                if is_list_of(&value, |character| {
                    character.is_ascii_alphanumeric() || character == '-'
                }) =>
            {
                Some(value.split(',').any(|protocol| matches!(protocol, "tcp" | "6")))
            }
            _ => None,
        };

        fits = match (fits, one) {
            // One condition that is not met is enough.
            (_, Some(false)) => return Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        };
    }

    fits
}

fn is_list_of(value: &str, allowed: impl Fn(char) -> bool) -> bool {
    !value.is_empty() && value.chars().all(|character| character == ',' || allowed(character))
}

/// The rule without its comment and its counter, which change nothing.
fn without_notes(line: &str) -> String {
    let line = line.split_once(" comment \"").map_or(line, |(rule, _)| rule);
    let mut words = line.split_whitespace();
    let mut kept = Vec::new();

    while let Some(word) = words.next() {
        if word == "counter" {
            // "counter packets 1 bytes 60"
            let mut rest = words.clone();

            if rest.next() == Some("packets") {
                words.nth(3);
            }
        } else {
            kept.push(word);
        }
    }

    kept.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(family: &str, policy: &str, rules: &str) -> NftFilter {
        let ruleset = format!(
            "table {family} f {{\n\tchain input {{\n\t\ttype filter hook input priority filter; policy {policy};\n{rules}\n\t}}\n}}"
        );

        NftFilter::parse(ruleset.lines())
    }

    const USUAL: &str = "ct state established,related accept\nct state invalid drop\niif \"lo\" accept\n\
        ip protocol icmp accept\nmeta l4proto { icmp, ipv6-icmp } accept\nicmpv6 type { nd-neighbor-solicit, echo-request } accept\n\
        tcp dport { 22, 80, 8000-8100 } counter packets 12 bytes 700 accept comment \"web, accept\"\nudp dport 53 accept";

    #[test]
    fn a_port_that_no_rule_opens_is_blocked() {
        let filter = chain("inet", "drop", USUAL);

        assert!(filter.refuses_by_default(false) && filter.refuses_by_default(true));
        assert_eq!(filter.reach(5432, false), Reach::Blocked);
        assert_eq!(filter.reach(53, false), Reach::Blocked, "open over UDP only");
        assert_eq!(filter.reach(80, false), Reach::Open);
        assert_eq!(filter.reach(8080, true), Reach::Open);
    }

    #[test]
    fn a_last_rule_that_refuses_everything_is_worth_a_policy() {
        for last in [
            "drop",
            "counter packets 1 bytes 2 drop",
            "reject with icmpx port-unreachable",
            "ct state new drop",
        ] {
            let filter = chain("inet", "accept", &format!("{USUAL}\n{last}"));

            assert!(filter.refuses_by_default(false), "{last}");
            assert_eq!(filter.reach(5432, false), Reach::Blocked, "{last}");
        }

        assert!(!chain("inet", "accept", USUAL).refuses_by_default(false));
        assert!(!chain("inet", "accept", "ip saddr 192.0.2.1 drop\ntcp dport 9200 drop").refuses_by_default(false));
        assert!(
            !NftFilter::parse(
                "table inet f {\nchain forward {\ntype filter hook forward priority 0; policy drop;\n}\n}".lines()
            )
            .refuses_by_default(false)
        );
    }

    #[test]
    fn what_is_open_to_somebody_in_particular_is_not_open_to_strangers() {
        let filter = |rule| chain("inet", "drop", rule).reach(5432, false);

        assert_eq!(filter("ip saddr 192.0.2.0/24 tcp dport 5432 accept"), Reach::Blocked);
        assert_eq!(filter("ip saddr { 192.0.2.1, 192.0.2.2 } accept"), Reach::Blocked);
        assert_eq!(filter("ip saddr 0.0.0.0/0 tcp dport 5432 accept"), Reach::Unknown);
        assert_eq!(filter("ip saddr != 192.0.2.1 tcp dport 5432 accept"), Reach::Unknown);
        assert_eq!(filter("ip saddr @amis tcp dport 5432 accept"), Reach::Unknown);
    }

    #[test]
    fn a_rule_that_is_not_understood_gives_no_conclusion() {
        for rule in [
            "jump services",
            "tcp dport vmap { 22 : accept, 5432 : accept }",
            "tcp dport @ouverts accept",
            "tcp dport != 22 accept",
            "tcp dport postgresql accept",
            "meta mark 0x1 accept",
            "iifname \"eth0\" accept",
            "ct state new,established accept",
            "tcp dport { 22, 80,",
        ] {
            let reach = chain("inet", "drop", &format!("{rule}\n5432 }} accept")).reach(5432, false);

            assert_ne!(reach, Reach::Blocked, "{rule}");
        }

        let doubtful = chain("inet", "drop", "meta mark 0x1 drop\ntcp dport 5432 accept");
        assert_eq!(doubtful.reach(5432, false), Reach::Unknown);
    }

    #[test]
    fn a_table_for_ipv4_does_not_filter_ipv6() {
        let filter = chain("ip", "drop", USUAL);

        assert!(filter.refuses_by_default(false));
        assert!(!filter.refuses_by_default(true));
    }

    #[test]
    fn finds_the_port_that_a_rule_closes() {
        let filter = chain(
            "inet",
            "accept",
            "tcp dport { 5432, 6379 } drop\nip saddr 192.0.2.1 tcp dport 9200 drop",
        );

        assert!(filter.closes(5432, false));
        assert!(!filter.closes(9200, false));
        assert!(!filter.closes(80, false));
    }
}
