//! The firewall tab of a server: what listens on it and what its rules say, put together.

use laravel::prelude::*;
use laravel::view::View;
use serde::Serialize;
use serde_json::{Value, json};

use crate::models::Server;
use crate::services::firewall::{
    self, Action, Endpoint, Listener, ListenerScope, Policy, Ports, Protocol, ReadFailure, Reading, Rule, Tool, Ufw,
};

/// Ports on which a server asks for its own address. ufw always lets the answers in.
const DHCP_CLIENTS: [u16; 2] = [68, 546];

/// Those that people want open more often than not.
const WEB: [u16; 2] = [80, 443];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Active,
    /// Active, but it lets in what no rule blocks.
    Open,
    Inactive,
    Firewalld,
    /// No tool, but rules written by hand.
    ByHand,
    Missing,
}

/// One line of the table of ports.
#[derive(Debug, Serialize)]
struct PortRow {
    #[serde(skip)]
    order: (u8, u16, u8),
    port: String,
    protocol: &'static str,
    programs: Vec<String>,
    /// The only address of the server it answers on.
    address: Option<String>,
    is_listening: bool,
    is_panel: bool,
    accesses: Vec<Access>,
    /// What the dialog is filled with to open it, None when it cannot or need not be.
    opening: Option<Value>,
}

/// Somebody who may use a port, or may not.
#[derive(Debug, PartialEq, Serialize)]
struct Access {
    who: String,
    level: Level,
    detail: Option<String>,
    removal: Option<Removal>,
    /// It comes from the line of every port, where it can be removed.
    #[serde(skip)]
    is_for_every_port: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Level {
    Open,
    Limited,
    Blocked,
    Unknown,
}

#[derive(Debug, PartialEq, Serialize)]
struct Removal {
    verb: &'static str,
    rule: String,
    question: String,
}

#[derive(Debug, Serialize)]
struct LocalPort {
    port: u16,
    protocol: &'static str,
    programs: Vec<String>,
    reason: &'static str,
}

#[derive(Debug, Serialize)]
struct BlockedAddress {
    network: String,
    comment: Option<String>,
    /// It still gets in by the ports that earlier rules open.
    is_late: bool,
    removal: Removal,
}

/// A port that listens and that no rule opens yet: turning the firewall on closes it unless it is ticked.
#[derive(Debug, Serialize)]
struct Candidate {
    value: String,
    port: u16,
    protocol: &'static str,
    programs: Vec<String>,
    is_ticked: bool,
}

#[derive(Debug, Serialize)]
struct FirewallPanel {
    server_id: i64,
    server_name: String,
    notice: Option<String>,
    failure: Option<String>,
    account: String,
    reading: Option<ReadingView>,
    has_no_rights: bool,
}

#[derive(Debug, Serialize)]
struct ReadingView {
    state: State,
    tool: Option<String>,
    incoming: Option<Policy>,
    outgoing: Option<Policy>,
    has_ipv6: bool,
    can_install: bool,
    install_obstacle: Option<&'static str>,
    knows_listeners: bool,
    is_agent: bool,
    panel_ports: Vec<u16>,
    has_docker: bool,
    docker_count: usize,
    ports: Vec<PortRow>,
    local_ports: Vec<LocalPort>,
    blocked: Vec<BlockedAddress>,
    candidates: Vec<Candidate>,
    special_rules: Vec<firewall::RawRules>,
    has_other_rules: bool,
}

/// Read the firewall of the server and show it.
pub async fn show(server: &Server) -> laravel::Result<View> {
    Ok(render(server, firewall::read(server).await?, None))
}

/// Say how a change ended, above what the server says now. A server that is cut off cannot say it.
pub async fn after(server: &Server, outcome: Result<(Reading, String), String>) -> laravel::Result<View> {
    match outcome {
        Ok((reading, notice)) => Ok(render(server, Ok(reading), Some(notice))),
        Err(failure) => {
            let mut panel = FirewallPanel::new(server);

            panel.failure = Some(failure);
            panel.reading = firewall::read(server)
                .await?
                .ok()
                .map(|reading| ReadingView::of(&reading));

            Ok(view("servers.partials.firewall", panel))
        }
    }
}

/// `notice` is said above the panel.
fn render(server: &Server, reading: Result<Reading, ReadFailure>, notice: Option<String>) -> View {
    let mut panel = FirewallPanel::new(server);

    panel.notice = notice;

    match reading {
        Ok(reading) => panel.reading = Some(ReadingView::of(&reading)),
        Err(ReadFailure::NoRights) => panel.has_no_rights = true,
        Err(ReadFailure::Failed(failure)) => panel.failure = Some(failure),
    }

    view("servers.partials.firewall", panel)
}

impl FirewallPanel {
    fn new(server: &Server) -> Self {
        Self {
            server_id: server.id,
            server_name: server.name.clone(),
            notice: None,
            failure: None,
            account: server.account().to_owned(),
            reading: None,
            has_no_rights: false,
        }
    }
}

impl ReadingView {
    fn of(reading: &Reading) -> Self {
        let ufw = match &reading.tool {
            Tool::Ufw(ufw) => Some(ufw),
            _ => None,
        };
        let mut special_rules: Vec<_> = ufw
            .map(|ufw| {
                ufw.rules
                    .iter()
                    .filter(|rule| !rule.is_simple())
                    .map(|rule| format!("ufw {}", rule.name()))
                    .collect::<Vec<_>>()
            })
            .filter(|lines| !lines.is_empty())
            .map(|lines| firewall::RawRules {
                origin: "ufw".to_owned(),
                lines,
            })
            .into_iter()
            .collect();

        special_rules.extend(reading.other_rules.clone());

        if let Tool::Firewalld { zones, .. } = &reading.tool {
            special_rules.push(firewall::RawRules {
                origin: "firewalld".to_owned(),
                lines: zones.lines().map(str::to_owned).collect(),
            });
        }

        let state = match &reading.tool {
            Tool::Ufw(ufw) if ufw.is_active && ufw.incoming == Policy::Allow => State::Open,
            Tool::Ufw(ufw) if ufw.is_active => State::Active,
            Tool::Ufw(_) => State::Inactive,
            Tool::Firewalld { .. } => State::Firewalld,
            Tool::None if reading.other_rules.is_empty() => State::Missing,
            Tool::None => State::ByHand,
        };
        let install_obstacle = reading.install_obstacle();

        Self {
            state,
            tool: match &reading.tool {
                Tool::Ufw(ufw) => Some(format!("ufw {}", ufw.version)),
                Tool::Firewalld { version, .. } => Some(format!("firewalld {version}")),
                Tool::None => None,
            },
            incoming: ufw.map(|ufw| ufw.incoming),
            outgoing: ufw.map(|ufw| ufw.outgoing),
            has_ipv6: ufw.is_none_or(|ufw| ufw.has_ipv6),
            can_install: install_obstacle.is_none(),
            install_obstacle: install_obstacle.filter(|_| reading.tool == Tool::None),
            knows_listeners: reading.listeners.is_some(),
            is_agent: reading.panel.is_agent,
            panel_ports: reading.panel.ports.iter().copied().collect(),
            has_docker: reading.docker.is_some(),
            docker_count: reading.docker.as_ref().map_or(0, |ports| ports.len()),
            ports: port_rows(reading, state),
            local_ports: local_ports(reading),
            blocked: ufw.map(blocked_addresses).unwrap_or_default(),
            candidates: ufw.map(|ufw| candidates(reading, ufw)).unwrap_or_default(),
            has_other_rules: !reading.other_rules.is_empty(),
            special_rules,
        }
    }
}

fn protocol_label(protocol: &Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "TCP",
        Protocol::Udp => "UDP",
        Protocol::Any | Protocol::Other(_) => "TCP et UDP",
    }
}

/// "80", "60000 à 61000".
fn port_label(ports: Ports) -> String {
    if ports.is_range() {
        format!("{} à {}", ports.first, ports.last)
    } else {
        ports.first.to_string()
    }
}

/// The listeners that a computer elsewhere may knock at, those of Docker aside.
fn reachable(reading: &Reading) -> impl Iterator<Item = &Listener> {
    reading
        .listeners
        .iter()
        .flatten()
        .filter(|listener| listener.scope != ListenerScope::Loopback && !is_dhcp_client(listener.endpoint))
}

fn is_dhcp_client(endpoint: Endpoint) -> bool {
    endpoint.is_udp && DHCP_CLIENTS.contains(&endpoint.port)
}

fn is_published(reading: &Reading, endpoint: Endpoint) -> bool {
    reading.docker.as_ref().is_some_and(|ports| ports.contains(&endpoint))
}

fn is_panel_port(reading: &Reading, endpoint: Endpoint) -> bool {
    !reading.panel.is_agent && !endpoint.is_udp && reading.panel.ports.contains(&endpoint.port)
}

fn port_rows(reading: &Reading, state: State) -> Vec<PortRow> {
    let ufw = match &reading.tool {
        Tool::Ufw(ufw) => Some(ufw),
        _ => None,
    };
    let mut rows: Vec<PortRow> = Vec::new();
    let mut listening: Vec<Endpoint> = Vec::new();

    for listener in reachable(reading) {
        if listening.contains(&listener.endpoint) {
            continue;
        }

        let endpoint = listener.endpoint;
        let same: Vec<_> = reachable(reading).filter(|other| other.endpoint == endpoint).collect();
        let is_docker = is_published(reading, endpoint);
        let accesses = match (is_docker, state) {
            (true, _) => vec![Access::from_docker(reading)],
            (_, State::Missing) => vec![Access::everyone()],
            (_, State::Firewalld) => vec![Access::unknown("Selon firewalld")],
            (_, State::ByHand) => vec![Access::unknown("Selon les règles du serveur")],
            _ => ufw
                .map(|ufw| accesses(reading, ufw, endpoint, &same))
                .unwrap_or_default(),
        };
        let mut programs: Vec<String> = Vec::new();

        for program in same.iter().flat_map(|listener| &listener.programs) {
            if !programs.contains(program) {
                programs.push(program.clone());
            }
        }

        listening.push(endpoint);
        rows.push(PortRow {
            order: (1, endpoint.port, u8::from(endpoint.is_udp)),
            port: endpoint.port.to_string(),
            protocol: protocol_label(&endpoint.protocol()),
            programs,
            address: match same[..] {
                [
                    Listener {
                        scope: ListenerScope::Address(address),
                        ..
                    },
                ] => Some(address.to_string()),
                _ => None,
            },
            is_listening: true,
            is_panel: is_panel_port(reading, endpoint),
            opening: opening(&accesses, Some((endpoint.port.into(), &endpoint.protocol()))).filter(|_| ufw.is_some()),
            accesses,
        });
    }

    // Published by Docker without a program of its own that listens.
    for endpoint in reading
        .docker
        .iter()
        .flatten()
        .filter(|endpoint| !listening.contains(endpoint))
    {
        rows.push(PortRow {
            order: (1, endpoint.port, u8::from(endpoint.is_udp)),
            port: endpoint.port.to_string(),
            protocol: protocol_label(&endpoint.protocol()),
            programs: vec!["docker".to_owned()],
            address: None,
            is_listening: true,
            is_panel: false,
            accesses: vec![Access::from_docker(reading)],
            opening: None,
        });
    }

    if let Some(ufw) = ufw {
        rows.extend(rows_without_program(reading, ufw, &listening));
    }

    rows.sort_by_key(|row| row.order);

    rows
}

/// What the rules open or close where no program answers, or on several ports at once.
fn rows_without_program(reading: &Reading, ufw: &Ufw, listening: &[Endpoint]) -> Vec<PortRow> {
    let mut rows: Vec<PortRow> = Vec::new();
    let mut seen: Vec<(Option<Ports>, &Protocol)> = Vec::new();
    let rules = || {
        ufw.rules
            .iter()
            .filter(|rule| rule.is_simple() && !rule.blocks_address())
    };

    for rule in rules() {
        let ports: Vec<_> = if rule.ports.is_empty() {
            vec![None]
        } else {
            rule.ports.iter().copied().map(Some).collect()
        };

        for ports in ports {
            let is_shown = ports.is_some_and(|ports| {
                !ports.is_range()
                    && listening
                        .iter()
                        .any(|endpoint| endpoint.port == ports.first && rule.protocol.covers(&endpoint.protocol()))
            });

            if is_shown || seen.contains(&(ports, &rule.protocol)) {
                continue;
            }
            seen.push((ports, &rule.protocol));

            let inside = |scope_is_local: bool| {
                let mut programs: Vec<String> = Vec::new();

                for listener in reading.listeners.iter().flatten().filter(|listener| {
                    ports.is_some_and(|ports| ports.contains(listener.endpoint.port))
                        && rule.protocol.covers(&listener.endpoint.protocol())
                        && (listener.scope == ListenerScope::Loopback) == scope_is_local
                }) {
                    programs.extend(
                        listener
                            .programs
                            .iter()
                            .filter(|name| !programs.contains(name))
                            .cloned()
                            .collect::<Vec<_>>(),
                    );
                }

                programs
            };
            let programs = inside(false);
            let accesses: Vec<_> = rules()
                .filter(|other| {
                    other.protocol == rule.protocol
                        && match ports {
                            Some(ports) => other.ports.contains(&ports),
                            None => other.ports.is_empty(),
                        }
                })
                .map(|rule| Access::by(reading, ufw, rule))
                .collect();

            rows.push(PortRow {
                order: match ports {
                    None => (0, 0, 0),
                    Some(ports) => (if programs.is_empty() { 2 } else { 1 }, ports.first, 2),
                },
                port: ports.map_or_else(|| "Tous les ports".to_owned(), port_label),
                protocol: protocol_label(&rule.protocol),
                is_listening: !programs.is_empty() || ports.is_none(),
                address: (programs.is_empty() && !inside(true).is_empty()).then(|| "127.0.0.1".to_owned()),
                programs: if programs.is_empty() { inside(true) } else { programs },
                is_panel: false,
                opening: None,
                accesses,
            });
        }
    }

    rows
}

/// Who may use a port on which a program listens, once ufw is active.
fn accesses(reading: &Reading, ufw: &Ufw, endpoint: Endpoint, listeners: &[&Listener]) -> Vec<Access> {
    let mut accesses: Vec<_> = ufw
        .rules
        .iter()
        .filter(|rule| {
            rule.is_simple() && !rule.blocks_address() && rule.covers_port(endpoint.port, &endpoint.protocol())
        })
        .map(|rule| {
            let mut access = Access::by(reading, ufw, rule);

            if rule.ports.is_empty() {
                access.removal = None;
                access.detail = Some("règle pour tous les ports".to_owned());
                access.is_for_every_port = access.level == Level::Limited;
            }

            access
        })
        .collect();
    let reach: Vec<_> = [false, true]
        .into_iter()
        .filter(|ipv6| {
            listeners
                .iter()
                .any(|listener| if *ipv6 { listener.is_ipv6 } else { listener.is_ipv4 })
        })
        .map(|ipv6| ufw.reach(endpoint, ipv6))
        .collect();

    if reach.iter().any(|reach| reach.is_uncertain) {
        accesses.push(Access::unknown("Selon une règle particulière, voir plus bas"));
    }

    let is_open = reach.iter().any(|reach| reach.is_everyone);

    // Already said of everyone.
    if is_open {
        accesses.retain(|access| !access.is_for_every_port);
    }

    if is_open && !accesses.iter().any(|access| access.level == Level::Open) {
        accesses.push(Access {
            detail: Some("rien ne le bloque par défaut".to_owned()),
            ..Access::everyone()
        });
    }

    if accesses
        .iter()
        .all(|access| access.level == Level::Blocked && access.who.starts_with("Sauf"))
        && !is_open
    {
        accesses.insert(
            0,
            if is_panel_port(reading, endpoint) && !ufw.is_active {
                Access {
                    detail: Some("la règle s'ajoute à l'activation".to_owned()),
                    ..Access::everyone()
                }
            } else {
                Access::nobody()
            },
        );
    }

    accesses
}

/// What fills the dialog that opens a port nobody can reach.
fn opening(accesses: &[Access], port: Option<(Ports, &Protocol)>) -> Option<Value> {
    let (ports, protocol) = port?;

    accesses
        .iter()
        .any(|access| access.level == Level::Blocked && access.removal.is_none())
        .then(
            || json!({ "port": ports.to_string(), "protocol": if *protocol == Protocol::Udp { "udp" } else { "tcp" } }),
        )
}

impl Access {
    fn everyone() -> Self {
        Self {
            who: "Tout le monde".to_owned(),
            level: Level::Open,
            detail: None,
            removal: None,
            is_for_every_port: false,
        }
    }

    fn nobody() -> Self {
        Self {
            who: "Bloqué".to_owned(),
            level: Level::Blocked,
            detail: None,
            removal: None,
            is_for_every_port: false,
        }
    }

    fn unknown(who: &str) -> Self {
        Self {
            who: who.to_owned(),
            level: Level::Unknown,
            detail: None,
            removal: None,
            is_for_every_port: false,
        }
    }

    fn from_docker(reading: &Reading) -> Self {
        let detail = match reading.tool {
            Tool::Ufw(_) => "publié par Docker, sans passer par ufw",
            _ => "publié par Docker",
        };

        Self {
            detail: Some(detail.to_owned()),
            ..Self::everyone()
        }
    }

    /// What a rule of ufw that the table can express gives or takes.
    fn by(reading: &Reading, ufw: &Ufw, rule: &Rule) -> Self {
        let lets_in = rule.action.lets_in();
        let mut details = Vec::new();

        if ufw.is_useless(rule) {
            details.push("sans effet, une règle plus ancienne passe avant".to_owned());
        }
        if rule.action == Action::Limit {
            details.push("tentatives répétées freinées".to_owned());
        }
        if ufw.has_ipv6 && rule.source.is_none() && rule.is_ipv4 != rule.is_ipv6 {
            details.push(
                if rule.is_ipv4 {
                    "IPv4 seulement"
                } else {
                    "IPv6 seulement"
                }
                .to_owned(),
            );
        }
        if let Some(application) = &rule.application {
            details.push(format!("profil {application}"));
        }
        // The line of the panel already says so.
        if let Some(comment) = rule
            .comment
            .as_ref()
            .filter(|comment| *comment != firewall::PANEL_COMMENT)
        {
            details.push(comment.clone());
        }

        let (who, level) = match (rule.source, lets_in) {
            (None, true) => ("Tout le monde".to_owned(), Level::Open),
            (Some(source), true) => (source.to_string(), Level::Limited),
            (None, false) => ("Bloqué".to_owned(), Level::Blocked),
            (Some(source), false) => (format!("Sauf {source}"), Level::Blocked),
        };
        let name = rule.name();

        Self {
            who,
            level,
            detail: Some(details.join(", ")).filter(|details| !details.is_empty()),
            removal: (!reading.needs_rule(&name)).then(|| Removal {
                verb: if lets_in { "Fermer" } else { "Retirer" },
                question: removal_question(ufw, rule, &name),
                rule: name,
            }),
            is_for_every_port: false,
        }
    }
}

/// What removing a rule does, which may be more than the line it is asked from.
fn removal_question(ufw: &Ufw, rule: &Rule, name: &str) -> String {
    let mut ports: Vec<String> = Vec::new();

    for ports_of_rule in ufw
        .rules
        .iter()
        .filter(|other| other.name() == name)
        .flat_map(|rule| &rule.ports)
    {
        let label = port_label(*ports_of_rule);

        if !ports.contains(&label) {
            ports.push(label);
        }
    }

    let what = match ports.as_slice() {
        [] => "tous les ports".to_owned(),
        [port] if !port.contains(' ') => format!("le port {port}"),
        [port] => format!("les ports {port}"),
        [others @ .., last] => format!("les ports {} et {last}", others.join(", ")),
    };
    let protocol = protocol_label(&rule.protocol);
    let stays_open = rule.source.is_none()
        && ufw.rules.iter().any(|other| {
            other.name() != name
                && other.is_simple()
                && other.action.lets_in()
                && other.source.is_none()
                && other.protocol.covers(&rule.protocol)
                && !rule.ports.is_empty()
                && rule
                    .ports
                    .iter()
                    .all(|ports| other.ports.is_empty() || other.ports.contains(ports))
        });

    match (rule.action.lets_in(), rule.source) {
        (true, None) if stays_open => {
            format!(
                "Retirer la règle qui ouvre {what} en {protocol} ? Une autre règle garde l'accès ouvert à tout le monde."
            )
        }
        (true, None) => {
            format!(
                "Fermer {what} en {protocol} ? Il ne restera que les adresses autorisées par d'autres règles, s'il y en a."
            )
        }
        (true, Some(source)) => format!("Fermer {what} en {protocol} à {source} ?"),
        (false, None) => format!("Retirer la règle qui bloque {what} en {protocol} ?"),
        (false, Some(source)) => format!("Ne plus bloquer {source} sur {what} en {protocol} ?"),
    }
}

fn blocked_addresses(ufw: &Ufw) -> Vec<BlockedAddress> {
    ufw.rules
        .iter()
        .filter(|rule| rule.blocks_address())
        .filter_map(|rule| {
            let network = rule.source?.to_string();

            Some(BlockedAddress {
                removal: Removal {
                    verb: "Débloquer",
                    rule: rule.name(),
                    question: format!("Débloquer {network} ? Elle pourra de nouveau atteindre les ports ouverts."),
                },
                comment: rule.comment.clone(),
                is_late: ufw.lets_in_before(rule),
                network,
            })
        })
        .collect()
}

fn local_ports(reading: &Reading) -> Vec<LocalPort> {
    let listeners: Vec<_> = reading.listeners.iter().flatten().collect();
    let mut ports: Vec<LocalPort> = Vec::new();

    for listener in &listeners {
        let reason = if is_dhcp_client(listener.endpoint) {
            "Reçoit l'adresse du serveur, toujours permis"
        } else if listener.scope == ListenerScope::Loopback
            && !listeners
                .iter()
                .any(|other| other.endpoint == listener.endpoint && other.scope != ListenerScope::Loopback)
        {
            "Seulement ce serveur"
        } else {
            continue;
        };

        let protocol = protocol_label(&listener.endpoint.protocol());

        if ports
            .iter()
            .any(|known| known.port == listener.endpoint.port && known.protocol == protocol)
        {
            continue;
        }

        ports.push(LocalPort {
            port: listener.endpoint.port,
            protocol,
            programs: listener.programs.clone(),
            reason,
        });
    }

    ports
}

fn candidates(reading: &Reading, ufw: &Ufw) -> Vec<Candidate> {
    let closed = Ufw {
        incoming: Policy::Deny,
        ..ufw.clone()
    };
    let mut candidates: Vec<Candidate> = Vec::new();

    for listener in reachable(reading) {
        let endpoint = listener.endpoint;
        let protocol = protocol_label(&endpoint.protocol());
        let value = format!("{}/{}", endpoint.port, protocol.to_lowercase());

        if is_panel_port(reading, endpoint)
            || is_published(reading, endpoint)
            || closed.reach(endpoint, false).is_everyone
            || candidates.iter().any(|candidate| candidate.value == value)
        {
            continue;
        }

        candidates.push(Candidate {
            is_ticked: !endpoint.is_udp
                && (WEB.contains(&endpoint.port) || reading.panel.ports.contains(&endpoint.port)),
            value,
            port: endpoint.port,
            protocol,
            programs: listener.programs.clone(),
        });
    }

    candidates
}
