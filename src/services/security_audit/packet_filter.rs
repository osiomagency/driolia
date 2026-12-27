//! Follows a connection from a stranger through the rules that `iptables -S` prints, those of ufw included.

use std::collections::HashMap;

use crate::models::Reach;

/// How many chains may send the connection from one to the other.
const MAX_DEPTH: usize = 12;

/// A long list of rules is not worth more time than this.
const MAX_STEPS: usize = 20_000;

/// As many lines as the script prints at most: some are missing beyond that.
const MAX_LINES: usize = 2000;

/// Ports that nobody opens on purpose: refusing them is what makes a firewall.
const UNUSED_PORTS: [i64; 2] = [9, 47_999];

/// Whether a rule applies to the connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fit {
    Yes,
    No,
    /// It depends on something the panel does not follow.
    Perhaps,
}

#[derive(Default)]
pub struct PacketFilter {
    policies: HashMap<String, bool>,
    chains: HashMap<String, Vec<Vec<String>>>,
    /// The interface that leads to the Internet.
    interface: String,
    is_cut: bool,
}

struct Walk {
    port: i64,
    steps: usize,
    may_be_accepted: bool,
    may_be_refused: bool,
}

impl PacketFilter {
    pub fn parse<'a>(lines: impl Iterator<Item = &'a str>, interface: &str) -> Self {
        let mut filter = Self {
            interface: interface.to_owned(),
            ..Self::default()
        };
        let mut count = 0;

        for line in lines {
            count += 1;

            let words = split(line);

            match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                ["-P", chain, policy] => {
                    filter.policies.insert(chain.to_owned(), policy == "ACCEPT");
                }
                ["-A", chain, ..] => {
                    filter
                        .chains
                        .entry(chain.to_owned())
                        .or_default()
                        .push(words[2..].to_vec());
                }
                _ => {}
            }
        }

        filter.is_cut = count >= MAX_LINES;

        filter
    }

    /// Whether it refuses the connections nobody asked for.
    pub fn refuses_by_default(&self) -> bool {
        UNUSED_PORTS.iter().any(|port| self.reach(*port) == Reach::Blocked)
    }

    /// Whether a stranger gets to this TCP port of the server.
    pub fn reach(&self, port: i64) -> Reach {
        self.follow("INPUT", port)
    }

    /// The same for a port of a container: Docker sends it there before the rules of the server are read.
    pub fn reach_of_container(&self, port: i64) -> Reach {
        self.follow("DOCKER-USER", port)
    }

    fn follow(&self, chain: &str, port: i64) -> Reach {
        let mut walk = Walk {
            port,
            steps: 0,
            may_be_accepted: false,
            may_be_refused: false,
        };
        let is_accepted = self
            .walk(chain, &mut walk, 0)
            .unwrap_or_else(|| self.policies.get(chain).copied().unwrap_or(true));
        let is_uncertain = if is_accepted {
            walk.may_be_refused
        } else {
            walk.may_be_accepted
        };

        if self.is_cut || walk.steps >= MAX_STEPS || is_uncertain {
            Reach::Unknown
        } else if is_accepted {
            Reach::Open
        } else {
            Reach::Blocked
        }
    }

    /// Whether the chain accepts the connection, or None when it leaves it to the one before.
    fn walk(&self, chain: &str, walk: &mut Walk, depth: usize) -> Option<bool> {
        for rule in self.chains.get(chain)? {
            walk.steps += 1;

            if walk.steps >= MAX_STEPS || depth > MAX_DEPTH {
                walk.may_be_accepted = true;
                walk.may_be_refused = true;

                return None;
            }

            let Some(target) = value_of(rule, "-j").or_else(|| value_of(rule, "-g")) else {
                continue;
            };
            let (fit, is_rate_limited) = self.fit(rule, walk.port);

            if fit == Fit::No {
                continue;
            }

            let verdict = match target {
                "ACCEPT" => Some(true),
                "DROP" | "REJECT" => Some(false),
                "RETURN" if fit == Fit::Yes => return None,
                "RETURN" => {
                    // The rest of the chain may not be read.
                    walk.may_be_accepted = true;
                    walk.may_be_refused = true;
                    None
                }
                _ => self.walk(target, walk, depth + 1),
            };

            match (fit, verdict) {
                (Fit::Yes, Some(is_accepted)) => return Some(is_accepted),
                (Fit::Perhaps, Some(true)) => walk.may_be_accepted = true,
                // Refusing those who insist leaves the port open to the others.
                (Fit::Perhaps, Some(false)) if !is_rate_limited => walk.may_be_refused = true,
                _ => {}
            }
        }

        None
    }

    /// Whether the rule applies to the first packet of a TCP connection from an address that no rule names,
    /// and whether that only depends on how often it tries.
    fn fit(&self, rule: &[String], port: i64) -> (Fit, bool) {
        let mut fit = Fit::Yes;
        let mut is_rate_limited = false;
        let mut is_followed = true;
        let mut is_negated = false;
        let mut module = "";
        let mut words = rule.iter().map(String::as_str).peekable();

        while let Some(option) = words.next() {
            if option == "!" {
                is_negated = true;
                continue;
            }

            if matches!(option, "-j" | "-g") {
                break;
            }

            let mut values = Vec::new();

            while let Some(value) = words.next_if(|word| !word.starts_with('-') && *word != "!") {
                values.push(value);
            }

            let value = values.first().copied().unwrap_or_default();
            let applies = match option {
                "-m" => {
                    module = value;
                    is_rate_limited |= is_about_rate(module);
                    continue;
                }
                "--comment" => continue,
                "-p" => fit_if(matches!(value, "tcp" | "6" | "all")),
                "-s" => fit_if(is_everywhere(value)),
                "-d" if is_everywhere(value) => Fit::Yes,
                "-i" => self.comes_from(value),
                "--dport" | "--dports" | "--ports" => fit_if(names_port(value, port)),
                "--ctstate" | "--state" => fit_if(value.split(',').any(|state| state == "NEW")),
                "--dst-type" => fit_if(value == "LOCAL"),
                "--syn" => Fit::Yes,
                // The source routing that nobody uses any more.
                "--rt-type" => Fit::No,
                _ if is_about_rate(module) => continue,
                _ => Fit::Perhaps,
            };
            let applies = match applies {
                Fit::Yes if is_negated => Fit::No,
                Fit::No if is_negated => Fit::Yes,
                applies => applies,
            };

            is_negated = false;
            is_followed &= applies != Fit::Perhaps;
            fit = weakest(fit, applies);
        }

        if is_rate_limited {
            fit = weakest(fit, Fit::Perhaps);
        }

        (fit, is_rate_limited && is_followed)
    }

    fn comes_from(&self, interface: &str) -> Fit {
        if self.interface.is_empty() {
            return if interface == "lo" { Fit::No } else { Fit::Perhaps };
        }

        fit_if(match interface.strip_suffix('+') {
            Some(prefix) => self.interface.starts_with(prefix),
            None => self.interface == interface,
        })
    }
}

fn is_about_rate(module: &str) -> bool {
    matches!(module, "limit" | "recent" | "hashlimit" | "connlimit")
}

fn fit_if(applies: bool) -> Fit {
    if applies { Fit::Yes } else { Fit::No }
}

fn weakest(one: Fit, other: Fit) -> Fit {
    match (one, other) {
        (Fit::No, _) | (_, Fit::No) => Fit::No,
        (Fit::Perhaps, _) | (_, Fit::Perhaps) => Fit::Perhaps,
        _ => Fit::Yes,
    }
}

fn is_everywhere(network: &str) -> bool {
    network.ends_with("/0")
}

/// "22", "80,443" or "27010:27020"
pub fn names_port(ports: &str, port: i64) -> bool {
    ports.split(',').any(|range| {
        let (first, last) = range.split_once([':', '-']).unwrap_or((range, range));

        matches!((first.parse::<i64>(), last.parse::<i64>()), (Ok(first), Ok(last)) if (first..=last).contains(&port))
    })
}

fn value_of<'a>(rule: &'a [String], option: &str) -> Option<&'a str> {
    let position = rule.iter().position(|word| word == option)?;

    rule.get(position + 1).map(String::as_str)
}

/// The words of a rule. Comments are between double quotes.
fn split(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut is_quoted = false;
    let mut characters = line.trim().chars();

    while let Some(character) = characters.next() {
        match character {
            '"' => is_quoted = !is_quoted,
            '\\' if is_quoted => word.extend(characters.next()),
            _ if character.is_whitespace() && !is_quoted => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            _ => word.push(character),
        }
    }

    if !word.is_empty() {
        words.push(word);
    }

    words
}

#[cfg(test)]
mod tests {
    use super::*;

    const UFW: &str = include_str!("../../../tests/fixtures/security-ufw.txt");

    fn section(name: &str) -> impl Iterator<Item = &'static str> {
        UFW.lines()
            .skip_while(move |line| line.strip_prefix("@@") != Some(name))
            .skip(1)
            .take_while(|line| !line.starts_with("@@"))
    }

    fn filter(rules: &str) -> PacketFilter {
        PacketFilter::parse(rules.lines(), "eth0")
    }

    #[test]
    fn follows_the_rules_of_ufw() {
        for tool in ["iptables", "ip6tables"] {
            let filter = PacketFilter::parse(section(tool), "enp0s2");

            assert!(filter.refuses_by_default(), "{tool}");

            for (port, reach) in [
                (22, Reach::Open),
                // `ufw limit` leaves it open.
                (2222, Reach::Open),
                (5432, Reach::Open),
                (27017, Reach::Open),
                (27021, Reach::Blocked),
                // Only opened to one address.
                (6379, Reach::Blocked),
                (9200, Reach::Blocked),
                (3306, Reach::Blocked),
            ] {
                assert_eq!(filter.reach(port), reach, "{tool} {port}");
            }
        }
    }

    #[test]
    fn a_server_without_rules_refuses_nothing() {
        let filter = filter("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-A INPUT -p tcp -m tcp --dport 6379 -j DROP");

        assert!(!filter.refuses_by_default());
        assert_eq!(filter.reach(6379), Reach::Blocked);
        assert_eq!(filter.reach(5432), Reach::Open);
        assert_eq!(filter.reach_of_container(5432), Reach::Open);
    }

    #[test]
    fn a_last_rule_that_refuses_everything_is_worth_a_policy() {
        let filter = filter(
            "-P INPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -i tailscale0 -j ACCEPT\n\
             -A INPUT -p tcp -m multiport --dports 80,443 -m comment --comment \"web -j DROP\" -j ACCEPT\n\
             -A INPUT ! -i eth0 -p tcp -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-port-unreachable",
        );

        assert!(filter.refuses_by_default());
        assert_eq!(filter.reach(443), Reach::Open);
        assert_eq!(filter.reach(6379), Reach::Blocked);
    }

    #[test]
    fn says_when_a_rule_is_beyond_it() {
        let filter = filter(
            "-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 6379 -m set --match-set friends src -j ACCEPT\n\
             -A INPUT -p tcp -m tcp --dport 5432 -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 9200 -m geoip --source-country FR -j LEAVE\n\
             -A LEAVE -j RETURN",
        );

        assert_eq!(filter.reach(6379), Reach::Unknown);
        assert_eq!(filter.reach(5432), Reach::Open);
        assert_eq!(filter.reach(9200), Reach::Blocked);
        assert!(filter.refuses_by_default());
    }

    #[test]
    fn chains_that_turn_in_circles_come_to_an_end() {
        let filter = filter("-P INPUT DROP\n-A INPUT -j A\n-A A -j B\n-A A -j B\n-A B -j A\n-A B -j A");

        assert_eq!(filter.reach(22), Reach::Unknown);
    }

    #[test]
    fn docker_rules_apply_to_containers() {
        let rules = "-P FORWARD DROP\n-N DOCKER-USER\n-A DOCKER-USER -j RETURN";
        assert_eq!(filter(rules).reach_of_container(6379), Reach::Open);

        let rules = "-A DOCKER-USER -i eth0 ! -s 10.0.0.0/8 -j DROP\n-A DOCKER-USER -j RETURN";
        assert_eq!(filter(rules).reach_of_container(6379), Reach::Blocked);
    }
}
