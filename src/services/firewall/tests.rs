use super::*;

/// What the reading script printed on a Debian 13 with a bit of everything, then on the same one untouched.
const ACTIVE: &str = include_str!("../../../tests/fixtures/firewall-active.txt");
const INACTIVE: &str = include_str!("../../../tests/fixtures/firewall-inactive.txt");

const SSH: &str = "allow proto tcp from any to any port 22";

fn reading(output: &str) -> Reading {
    reading::parse(output, false).unwrap()
}

/// An inactive ufw with these lines in user.rules.
fn with_rules(rules: &str) -> Reading {
    reading(&INACTIVE.replace("=== ufw-rules\n", &format!("=== ufw-rules\n{rules}\n")))
}

fn ufw(reading: &Reading) -> &Ufw {
    reading.ufw().unwrap()
}

fn network(text: &str) -> Network {
    text.parse().unwrap()
}

fn endpoint(name: &str) -> Endpoint {
    name.parse().unwrap()
}

#[test]
fn a_real_server_is_read() {
    let reading = reading(ACTIVE);
    let ufw = ufw(&reading);

    assert_eq!(ufw.version, "0.36.2");
    assert!(ufw.is_active && ufw.has_ipv6);
    assert_eq!((ufw.incoming, ufw.outgoing), (Policy::Deny, Policy::Allow));
    assert_eq!(ufw.rules.len(), 20);
    assert_eq!(
        reading.other_rules,
        [],
        "the chains of ufw are not rules written by hand"
    );
    assert_eq!(reading.docker, None);
    assert!(reading.has_apt && !reading.persistent_rules);
    assert_eq!(
        reading.panel,
        PanelAccess {
            ports: [22].into(),
            address: Some("10.0.2.2".parse().unwrap()),
            is_agent: false,
        }
    );

    let listeners: Vec<_> = reading
        .listeners
        .unwrap()
        .into_iter()
        .map(|listener| {
            let scope = match listener.scope {
                ListenerScope::Everywhere => "*".to_owned(),
                ListenerScope::Address(address) => address.to_string(),
                ListenerScope::Loopback => "lo".to_owned(),
            };

            (
                listener.endpoint.port,
                listener.endpoint.is_udp,
                scope,
                listener.programs.join("+"),
                listener.is_ipv4,
                listener.is_ipv6,
            )
        })
        .collect();
    let line = |port, is_udp, scope: &str, program: &str, ipv4, ipv6| {
        (port, is_udp, scope.to_owned(), program.to_owned(), ipv4, ipv6)
    };
    assert_eq!(
        listeners,
        [
            line(22, false, "*", "sshd", true, true),
            line(53, false, "lo", "systemd-resolve", true, false),
            line(53, true, "lo", "systemd-resolve", true, false),
            line(68, true, "10.0.2.15", "systemd-network", true, false),
            line(80, false, "*", "nginx", true, true),
            line(5355, false, "*", "systemd-resolve", true, true),
            line(5355, true, "*", "systemd-resolve", true, true),
            line(8080, false, "*", "python3", true, true),
        ]
    );
}

#[test]
fn an_answer_that_is_not_from_root_is_not_read() {
    assert_eq!(reading::parse("sudo: a password is required\n", false), None);
    assert_eq!(
        reading::parse(&ACTIVE.replace("=== user\n0", "=== user\n1000"), false),
        None
    );
    assert_eq!(
        reading::parse(ACTIVE.split("=== iptables").next().unwrap(), false),
        None
    );
}

#[test]
fn rules_written_by_hand_are_told_from_those_of_the_tools() {
    let output = INACTIVE.split("\n=== iptables").next().unwrap().to_owned()
        + r#"
=== iptables
-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER
-N f2b-sshd
-N ufw-user-input
-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd
-A INPUT -j ufw-before-input
-A INPUT -s 192.0.2.0/24 -j ACCEPT
-A FORWARD -j DOCKER-USER
-A FORWARD -o docker0 -j DOCKER
-A FORWARD -i docker0 ! -o docker0 -j ACCEPT
-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -j ACCEPT
-A DOCKER-USER -j RETURN
-A DOCKER-USER -s 192.0.2.7/32 -j DROP
-A f2b-sshd -j RETURN

=== end
"#;
    let reading = reading(&output.replace("=== ufw-files\n", "=== ufw-files\nbefore.rules > -A ufw-before-input -p tcp --dport 9999 -j ACCEPT\nbefore.rules < -A ufw-before-input -p icmp -j ACCEPT\n"));

    assert_eq!(
        reading.other_rules,
        [
            RawRules {
                origin: "/etc/ufw/before.rules".to_owned(),
                lines: vec![
                    "-A ufw-before-input -p tcp --dport 9999 -j ACCEPT".to_owned(),
                    "(retirée) -A ufw-before-input -p icmp -j ACCEPT".to_owned(),
                ],
            },
            RawRules {
                origin: "iptables".to_owned(),
                lines: vec![
                    "-P INPUT DROP".to_owned(),
                    "-A INPUT -s 192.0.2.0/24 -j ACCEPT".to_owned(),
                    "-A DOCKER-USER -s 192.0.2.7/32 -j DROP".to_owned(),
                ],
            },
        ]
    );
}

#[test]
fn turning_it_on_opens_the_door_of_the_panel_before() {
    let plan = reading(INACTIVE).enable(&[endpoint("80/tcp")].into()).unwrap();

    assert_eq!(
        plan.commands,
        [
            "ufw 'allow' 'proto' 'tcp' 'from' 'any' 'to' 'any' 'port' '80'",
            "ufw 'allow' 'proto' 'tcp' 'from' 'any' 'to' 'any' 'port' '22' 'comment' 'SSH, utilisé par le panel'",
            "ufw --force enable",
        ]
    );
}

#[test]
fn a_door_that_is_already_open_is_left_as_it_is() {
    for rules in [
        "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
        "limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
        "allow tcp 20:30 0.0.0.0/0 any 10.0.0.0/8 in",
        "allow any any 0.0.0.0/0 any 10.0.2.2 in",
        "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in_eth0",
    ] {
        let plan = with_rules(rules).enable(&BTreeSet::new()).unwrap();

        assert_eq!(plan.commands, ["ufw --force enable"], "{rules}");
    }
}

#[test]
fn a_door_kept_for_others_opens_to_the_panel_alone() {
    for rules in [
        "allow tcp 22 0.0.0.0/0 any 203.0.113.4 in",
        "deny tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
        "deny any any 0.0.0.0/0 any 10.0.0.0/8 in",
    ] {
        let plan = with_rules(rules).enable(&BTreeSet::new()).unwrap();

        assert_eq!(
            plan.commands,
            [
                "ufw prepend 'allow' 'proto' 'tcp' 'from' '10.0.2.2' 'to' 'any' 'port' '22' 'comment' 'SSH, utilisé par le panel'",
                "ufw --force enable",
            ],
            "{rules}"
        );
    }
}

#[test]
fn it_is_not_turned_on_without_knowing_the_door_of_the_panel() {
    let blind = INACTIVE.replace("10.0.2.2 ", "").replace("port 22", "");
    assert!(
        reading(&blind)
            .enable(&BTreeSet::new())
            .unwrap_err()
            .contains("par quel port SSH")
    );

    // sshd says which one when the connection does not.
    let plan = reading(&INACTIVE.replace("10.0.2.2 ", "").replace("port 22", "port 2200"));
    assert!(plan.enable(&BTreeSet::new()).unwrap().commands[0].contains("'2200'"));

    // An agent calls the panel: it asks for nothing.
    let plan = reading::parse(INACTIVE, true)
        .unwrap()
        .enable(&BTreeSet::new())
        .unwrap();
    assert_eq!(plan.commands, ["ufw --force enable"]);
}

#[test]
fn a_firewall_that_lets_everything_in_blocks_by_default_once_turned_on() {
    let open = ACTIVE.replace(r#"INPUT_POLICY="DROP""#, r#"INPUT_POLICY="ACCEPT""#);

    assert_eq!(
        reading(&open).enable(&BTreeSet::new()).unwrap().commands,
        ["ufw default deny incoming"]
    );
}

#[test]
fn the_panel_never_blocks_itself() {
    let reading = reading(ACTIVE);

    for text in ["10.0.2.2", "10.0.2.0/24", "10.0.0.0/7", "::ffff:10.0.2.2"] {
        assert!(
            reading.block(network(text), None).unwrap_err().contains("le couperait"),
            "{text}"
        );
    }
    assert!(
        reading
            .block(network("::/0"), None)
            .unwrap_err()
            .contains("tout Internet")
    );
    assert!(reading.block(network("10.0.2.3"), None).is_ok());
}

#[test]
fn the_rule_that_lets_the_panel_in_cannot_go() {
    let alone = with_rules("allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in");
    assert!(alone.needs_rule(SSH));
    assert!(alone.remove(SSH).unwrap_err().contains("il serait coupé"));

    // On this server a profile and a range of addresses open it as well.
    let reading = reading(ACTIVE);
    assert!(!reading.needs_rule(SSH));
    assert_eq!(
        reading.remove(SSH).unwrap().commands,
        ["ufw --force delete 'allow' 'proto' 'tcp' 'from' 'any' 'to' 'any' 'port' '22'"]
    );

    // Taking away an exception can shut the door too.
    let excepted = with_rules(
        "allow tcp 22 0.0.0.0/0 any 10.0.2.2 in\ndeny tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\nallow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in",
    );
    assert!(excepted.needs_rule("allow proto tcp from 10.0.2.2 to any port 22"));
}

#[test]
fn only_a_simple_rule_that_exists_is_removed() {
    let reading = reading(ACTIVE);

    for name in ["", "1", "allow proto tcp from any to any port 23", "allow; reboot"] {
        assert!(reading.remove(name).unwrap_err().contains("n'existe plus"), "{name}");
    }
    assert!(
        reading
            .remove("allow out from any to any port 53")
            .unwrap_err()
            .contains("écrite à la main")
    );
}

#[test]
fn an_address_is_blocked_ahead_of_the_other_rules() {
    let plan = with_rules("allow any any 0.0.0.0/0 any 203.0.113.0/24 in")
        .block(network("203.0.113.9/24"), Some("l'intrus"))
        .unwrap();

    // ufw would skip the new rule, without an error, if its twin was still there.
    assert_eq!(
        plan.commands,
        [
            "ufw --force delete 'allow' 'from' '203.0.113.0/24' 'to' 'any'",
            "ufw prepend 'deny' 'from' '203.0.113.0/24' 'to' 'any' 'comment' 'l’intrus'",
        ]
    );

    assert!(
        reading(ACTIVE)
            .block(network("198.51.100.0/24"), None)
            .unwrap_err()
            .contains("déjà bloquée")
    );
}

#[test]
fn a_block_that_came_too_late_can_be_asked_for_again() {
    let reading = with_rules("allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in\ndeny any any 0.0.0.0/0 any 203.0.113.9 in");
    let late = &ufw(&reading).rules[1];

    assert!(ufw(&reading).lets_in_before(late));
    assert_eq!(reading.block(network("203.0.113.9"), None).unwrap().commands.len(), 2);
}

#[test]
fn a_range_for_both_protocols_takes_two_rules() {
    let plan = reading(ACTIVE)
        .open(
            "70-75".parse().unwrap(),
            Protocol::Any,
            Some(network("2001:db8::/32")),
            None,
        )
        .unwrap();

    assert_eq!(
        plan.commands,
        [
            "ufw 'allow' 'proto' 'tcp' 'from' '2001:db8::/32' 'to' 'any' 'port' '70:75'",
            "ufw 'allow' 'proto' 'udp' 'from' '2001:db8::/32' 'to' 'any' 'port' '70:75'",
        ]
    );
}

#[test]
fn opening_what_an_earlier_rule_blocks_is_refused() {
    let reading =
        with_rules("deny any 8000:9000 0.0.0.0/0 any 0.0.0.0/0 in\ndeny any any 0.0.0.0/0 any 192.0.2.0/24 in");
    let open = |port: u16, source: Option<&str>| reading.open(port.into(), Protocol::Tcp, source.map(network), None);

    assert!(
        open(8080, None)
            .unwrap_err()
            .contains("deny from any to any port 8000:9000")
    );
    assert!(
        open(443, Some("192.0.2.7"))
            .unwrap_err()
            .contains("deny from 192.0.2.0/24")
    );
    assert!(open(443, None).is_ok());
    // Its own twin is replaced, not in the way.
    assert!(reading_with_twin().open(25.into(), Protocol::Tcp, None, None).is_ok());
}

fn reading_with_twin() -> Reading {
    with_rules("reject tcp 25 0.0.0.0/0 any 0.0.0.0/0 in")
}

#[test]
fn ipv6_is_refused_where_ufw_does_not_handle_it() {
    let reading = reading(&ACTIVE.replace("IPV6=yes", "IPV6=no"));

    assert!(
        reading
            .block(network("2001:db8::1"), None)
            .unwrap_err()
            .contains("IPv6")
    );
    assert!(!ufw(&reading).reach(endpoint("80/tcp"), true).is_everyone);
    assert!(ufw(&reading).reach(endpoint("80/tcp"), false).is_everyone);
}

#[test]
fn rules_apply_in_order() {
    let reading = reading(ACTIVE);
    let ufw = ufw(&reading);
    let named = |name: &str| ufw.rules.iter().find(|rule| rule.name() == name).unwrap();

    assert!(ufw.is_useless(named("deny proto tcp from 192.0.2.9 to any port 80")));
    assert!(!ufw.is_useless(named("reject proto tcp from any to any port 25")));
    assert!(!ufw.lets_in_before(named("deny from 198.51.100.0/24 to any")));

    let reach = ufw.reach(endpoint("9000/tcp"), false);
    assert!(reach.is_uncertain && !reach.is_everyone);
    assert!(!ufw.reach(endpoint("25/tcp"), false).is_everyone);
}

#[test]
fn a_change_that_ufw_skipped_is_noticed() {
    let reading = reading(ACTIVE);
    let plan = reading.block(network("192.0.2.200"), None).unwrap();

    assert!(!plan.is_done(&reading));
    assert!(reading.remove(SSH).is_ok_and(|plan| !plan.is_done(&reading)));
    assert!(!reading.disable().unwrap().is_done(&reading));
}

#[test]
fn ufw_is_not_installed_where_something_else_rules() {
    let bare = INACTIVE.split("\n=== ufw\n").next().unwrap().to_owned();
    let end = "\n=== end\n";
    let persistent = bare.replace("apt\n", "apt\niptables-persistent install ok installed\n");
    let firewalld = format!("{bare}\n=== firewalld\n2.3.1\npublic (default, active)\n  services: ssh\n{end}");

    assert_eq!(reading(&format!("{bare}{end}")).install_obstacle(), None);
    assert!(
        reading(&format!("{persistent}{end}"))
            .install_obstacle()
            .unwrap()
            .contains("iptables-persistent")
    );
    assert!(
        reading(&format!("{}{end}", bare.replace("apt\n", "")))
            .install_obstacle()
            .unwrap()
            .contains("Debian")
    );
    assert!(reading(&firewalld).install_obstacle().unwrap().contains("firewalld"));
    assert!(
        reading(&firewalld)
            .open(80.into(), Protocol::Tcp, None, None)
            .unwrap_err()
            .contains("firewalld")
    );
}
