//! The firewall of a server: what it lets in, and how to change it.
//!
//! The panel drives ufw. It only shows firewalld and the rules written by hand. A change is planned from a
//! fresh reading of the server, made under the watch of `guarded_change`, then looked for in a second reading.

mod reading;
mod rules;

use std::collections::BTreeSet;
use std::time::Duration;

use crate::models::{Server, User};
use crate::services::guarded_change::{self, GuardedChange};
use crate::services::ssh::ServerConnector;
use crate::services::{server_commander, server_inventory, system_updates};

pub use reading::{Endpoint, Listener, ListenerScope, PanelAccess, Policy, RawRules, Reading, Tool, Ufw};
pub use rules::{Action, Network, Ports, Protocol, Rule};

const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Written beside the rule that lets the panel in.
pub const PANEL_COMMENT: &str = "SSH, utilisé par le panel";

/// Holds no single quote: it is passed to `sh -c` between single quotes. An earlier ufw may have left its
/// settings behind: it must not come back active on its own, with rules nobody has looked at.
const INSTALL: &str = r#"
[ -f /etc/ufw/ufw.conf ] && sed -i "s/^ENABLED=.*/ENABLED=no/" /etc/ufw/ufw.conf
export DEBIAN_FRONTEND=noninteractive
echo "ufw ufw/enable boolean false" | debconf-set-selections
apt-get update
apt-get -y --no-remove -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install ufw
"#;

const SAVE: &str = r#"test -f /etc/ufw/user.rules
mkdir "$keep/ufw"
cp -a /etc/ufw/*.rules /etc/ufw/ufw.conf "$keep/ufw/"
cp -a /etc/default/ufw "$keep/default"
LC_ALL=C ufw status > "$keep/status""#;

/// `reload` stops and starts ufw with the files it finds, but does nothing once ufw is disabled: the files
/// come back before it when ufw was active, and after `disable`, which writes to them, when it was not.
const UNDO: &str = r#"restore() {
    cp -a "$keep/ufw/." /etc/ufw/
    cp -a "$keep/default" /etc/default/ufw
}
if grep -q '^Status: active' "$keep/status"; then
    restore
    # ufw writes its files again while it reads them.
    { ufw reload || ufw --force enable; } && restore
else
    ufw --force disable
    restore
fi"#;

#[derive(Clone, Debug, PartialEq)]
pub enum ReadFailure {
    /// The account of the panel is not root, and sudo refuses it.
    NoRights,
    Failed(String),
}

pub async fn read(server: &Server) -> laravel::Result<Result<Reading, ReadFailure>> {
    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let result = match connector
        .run(server, &reading::command(server), None, Some(READ_TIMEOUT))
        .await
    {
        Ok(result) => result,
        Err(error) => return Ok(Err(ReadFailure::Failed(error.to_string()))),
    };

    if let Some(reading) = reading::parse(&result.output, server.connection.is_agent()) {
        return Ok(Ok(reading));
    }

    Ok(Err(if result.timed_out {
        ReadFailure::Failed("La lecture du pare-feu a pris trop de temps.".to_owned())
    } else if server.needs_sudo() && result.output.contains("sudo:") {
        ReadFailure::NoRights
    } else {
        ReadFailure::Failed(format!(
            "Le pare-feu n'a pas pu être lu. Réponse du serveur : {}",
            match server_inventory::reason(&result) {
                reason if reason.is_empty() => "aucune.".to_owned(),
                reason => reason,
            }
        ))
    }))
}

/// A change that is allowed, ready to be made.
#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    /// Names it in the history of the server.
    label: String,
    /// Commands for a shell, every value quoted.
    commands: Vec<String>,
    /// What to say once it is made.
    pub notice: String,
    /// What the server must then answer, since ufw also succeeds when it skips a rule.
    is_active: bool,
    present: Vec<Rule>,
    absent: Vec<Rule>,
}

impl Plan {
    fn is_done(&self, reading: &Reading) -> bool {
        let Tool::Ufw(ufw) = &reading.tool else {
            return false;
        };
        let has = |rule: &Rule| {
            ufw.rules
                .iter()
                .any(|other| other.action == rule.action && other.is_twin_of(rule))
        };

        ufw.is_active == self.is_active && self.present.iter().all(has) && !self.absent.iter().any(has)
    }
}

/// Make the change. The inner error says why the server is as it was before, or what is left to check.
pub async fn make(server: &Server, user: &User, plan: &Plan) -> laravel::Result<Result<Reading, String>> {
    let change = guarded(&plan.label, &plan.commands);

    if let Err(failure) = guarded_change::run(server, user, &change).await? {
        return Ok(Err(if failure.is_empty() {
            "ufw a refusé ce changement. Rien n'a changé.".to_owned()
        } else {
            failure
        }));
    }

    Ok(match read(server).await? {
        Ok(reading) if plan.is_done(&reading) => Ok(reading),
        Ok(_) => Err("ufw n'a signalé aucune erreur, mais ce changement n'apparaît pas dans ses règles.".to_owned()),
        Err(_) => Err("Le changement est fait, mais le pare-feu n'a pas pu être relu. Recharge la page.".to_owned()),
    })
}

/// Install ufw, which stays inactive. Nothing is filtered until it is turned on, so nothing can be cut off:
/// this does not go through `guarded_change`, whose minute could end before the installation does.
pub async fn install(server: &Server, user: &User, reading: &Reading) -> laravel::Result<Result<Reading, String>> {
    if let Some(obstacle) = reading.install_obstacle() {
        return Ok(Err(obstacle.to_owned()));
    }

    let command = system_updates::unattended(server, "Installer ufw", INSTALL);
    let result = match server_commander::run(server, Some(user), &command, None).await? {
        Ok(result) => result,
        Err(error) => return Ok(Err(error.to_string())),
    };

    if !result.is_successful() {
        // apt says what went wrong at the end.
        let lines: Vec<_> = result.output.trim().lines().rev().take(3).collect();

        return Ok(Err(format!(
            "ufw n'a pas pu être installé : {}",
            lines.into_iter().rev().collect::<Vec<_>>().join(" ")
        )));
    }

    Ok(match read(server).await? {
        Ok(reading) if matches!(reading.tool, Tool::Ufw(_)) => Ok(reading),
        _ => Err("L'installation s'est terminée, mais ufw ne répond pas. Recharge la page.".to_owned()),
    })
}

/// Commands of ufw, with what puts its files and its state back as they were. Every value must be quoted.
pub fn guarded(label: &str, commands: &[String]) -> GuardedChange {
    GuardedChange {
        label: label.to_owned(),
        save: SAVE.to_owned(),
        apply: commands.join("\n"),
        undo: UNDO.to_owned(),
    }
}

impl Reading {
    /// Why the panel does not install ufw here, None when it can.
    pub fn install_obstacle(&self) -> Option<&'static str> {
        match self.tool {
            Tool::Ufw(_) => Some("ufw est déjà installé."),
            Tool::Firewalld { .. } => Some("firewalld gère déjà le pare-feu de ce serveur."),
            Tool::None if self.persistent_rules => Some(
                "Le paquet iptables-persistent garde déjà les règles de ce serveur, et ufw ne s'installe pas à côté.",
            ),
            Tool::None if !self.has_apt => Some("Le panel n'installe ufw que sur Debian et Ubuntu."),
            Tool::None => None,
        }
    }

    /// Turn ufw on, or have it block again what no rule opens. The ports in `open` get a rule first, and so
    /// does the one the panel comes through.
    pub fn enable(&self, open: &BTreeSet<Endpoint>) -> Result<Plan, String> {
        let ufw = self.ufw()?;
        let mut added: Vec<(bool, Rule)> = open
            .iter()
            .map(|endpoint| {
                (
                    false,
                    Rule::incoming(Action::Allow, endpoint.protocol(), Some(endpoint.port.into()), None),
                )
            })
            .collect();

        if !self.panel.is_agent {
            if self.panel.ports.is_empty() {
                return Err(
                    "Le panel n'a pas trouvé par quel port SSH il se connecte : activer le pare-feu pourrait le couper."
                        .to_owned(),
                );
            }
            if !ufw.has_ipv6 && self.panel.address.is_some_and(|address| address.is_ipv6()) {
                return Err(
                    "Le panel se connecte en IPv6, qu'ufw bloque en entier sur ce serveur. Mets IPV6=yes dans /etc/default/ufw."
                        .to_owned(),
                );
            }

            added.extend(self.missing_panel_rules(ufw)?);
        }

        let mut rules = ufw.rules.clone();
        let mut commands = Vec::new();

        for (is_first, rule) in &added {
            if let Some(blocker) = blocker(&rules, rule).filter(|_| !is_first) {
                return Err(is_blocked_by(blocker));
            }

            commands.extend(insertion(&rules, rule, *is_first));
            rules = with_rule(&rules, rule, *is_first);
        }

        if ufw.incoming == Policy::Allow {
            commands.push("ufw default deny incoming".to_owned());
        }
        if !ufw.is_active {
            commands.push("ufw --force enable".to_owned());
        }

        Ok(Plan {
            label: "Activer le pare-feu".to_owned(),
            commands,
            notice: "Le pare-feu est actif. Seuls les ports ouverts ci-dessous restent joignables.".to_owned(),
            is_active: true,
            present: added.into_iter().map(|(_, rule)| rule).collect(),
            absent: Vec::new(),
        })
    }

    pub fn disable(&self) -> Result<Plan, String> {
        self.ufw()?;

        Ok(Plan {
            label: "Désactiver le pare-feu".to_owned(),
            commands: vec!["ufw --force disable".to_owned()],
            notice: "Le pare-feu est inactif. Ses règles sont gardées pour la prochaine fois.".to_owned(),
            is_active: false,
            present: Vec::new(),
            absent: Vec::new(),
        })
    }

    /// Open ports to everyone, or to one address.
    pub fn open(
        &self,
        ports: Ports,
        protocol: Protocol,
        source: Option<Network>,
        comment: Option<&str>,
    ) -> Result<Plan, String> {
        let ufw = self.ufw()?;
        // ufw only takes several ports with a protocol.
        let protocols = if ports.is_range() && protocol == Protocol::Any {
            vec![Protocol::Tcp, Protocol::Udp]
        } else {
            vec![protocol]
        };
        let added: Vec<_> = protocols
            .into_iter()
            .map(|protocol| Rule::incoming(Action::Allow, protocol, Some(ports), source).with_comment(comment))
            .collect();

        self.accepts_family(ufw, source)?;

        if let Some(blocker) = added.iter().find_map(|rule| blocker(&ufw.rules, rule)) {
            return Err(is_blocked_by(blocker));
        }

        let what = if ports.is_range() {
            format!("Les ports {} à {} sont ouverts", ports.first, ports.last)
        } else {
            format!("Le port {} est ouvert", ports.first)
        };

        Ok(Plan {
            label: format!(
                "Ouvrir {ports} à {}",
                source.map_or_else(|| "tout le monde".to_owned(), |source| source.to_string())
            ),
            commands: added
                .iter()
                .flat_map(|rule| insertion(&ufw.rules, rule, false))
                .collect(),
            notice: match source {
                Some(source) => format!("{what} à {source}."),
                None => format!("{what} à tout le monde."),
            },
            is_active: ufw.is_active,
            present: added,
            absent: Vec::new(),
        })
    }

    /// Block an address, ahead of every other rule.
    pub fn block(&self, network: Network, comment: Option<&str>) -> Result<Plan, String> {
        let ufw = self.ufw()?;
        let network = network.normalized();

        if network.is_everywhere() {
            return Err("Cette plage couvre tout Internet. Pour tout fermer, ferme les ports.".to_owned());
        }
        if let Some(address) = self.panel.address.filter(|address| network.contains(*address)) {
            return Err(format!(
                "Le panel se connecte à ce serveur depuis {address} : bloquer {network} le couperait."
            ));
        }

        self.accepts_family(ufw, Some(network))?;

        let rule = Rule::incoming(Action::Deny, Protocol::Any, None, Some(network)).with_comment(comment);

        // One that comes too late is worth asking for again: it goes first this time.
        if ufw
            .rules
            .iter()
            .any(|other| other.blocks_address() && other.is_twin_of(&rule) && !ufw.lets_in_before(other))
        {
            return Err(format!("{network} est déjà bloquée."));
        }

        Ok(Plan {
            label: format!("Bloquer {network}"),
            commands: insertion(&ufw.rules, &rule, true),
            notice: format!("{network} est bloquée."),
            is_active: ufw.is_active,
            present: vec![rule],
            absent: Vec::new(),
        })
    }

    /// Take a rule away, by its name and never by its number, which changes with the others.
    pub fn remove(&self, name: &str) -> Result<Plan, String> {
        let ufw = self.ufw()?;
        let (removed, kept): (Vec<_>, Vec<_>) = ufw.rules.iter().cloned().partition(|rule| rule.name() == name);

        let Some(rule) = removed.first() else {
            return Err("Cette règle n'existe plus sur le serveur.".to_owned());
        };
        if !rule.is_simple() {
            return Err("Le panel ne touche pas à cette règle : elle a été écrite à la main.".to_owned());
        }
        if self.would_shut_the_panel_out(ufw, &kept) {
            return Err(
                "Le panel se connecte à ce serveur par ce port : sans cette règle, il serait coupé.".to_owned(),
            );
        }

        Ok(Plan {
            label: format!("Retirer la règle {name}"),
            commands: vec![deletion(rule)],
            notice: match rule.source {
                Some(source) if rule.blocks_address() => format!("{source} n'est plus bloquée."),
                _ => "La règle est retirée.".to_owned(),
            },
            is_active: ufw.is_active,
            present: Vec::new(),
            absent: removed,
        })
    }

    /// Whether the panel may come back in with these rules and not with the ones left.
    fn would_shut_the_panel_out(&self, ufw: &Ufw, left: &[Rule]) -> bool {
        self.panel.is_let_in(ufw.incoming, &ufw.rules) && !self.panel.is_let_in(ufw.incoming, left)
    }

    /// Whether removing this rule would shut the panel out.
    pub fn needs_rule(&self, name: &str) -> bool {
        self.ufw().is_ok_and(|ufw| {
            let left: Vec<_> = ufw.rules.iter().filter(|rule| rule.name() != name).cloned().collect();

            self.would_shut_the_panel_out(ufw, &left)
        })
    }

    /// The rules that let the panel in once ufw is active, when none does yet, and whether they go first.
    fn missing_panel_rules(&self, ufw: &Ufw) -> Result<Vec<(bool, Rule)>, String> {
        self.panel
            .ports
            .iter()
            .filter(|port| !self.panel.enters_by(**port, Policy::Deny, &ufw.rules))
            .map(|port| {
                let is_restricted = ufw
                    .rules
                    .iter()
                    .any(|rule| rule.is_simple() && rule.covers_port(*port, &Protocol::Tcp));
                // Somebody chose who may use this port: only the panel is added.
                let source = if is_restricted {
                    let address = self.panel.address.ok_or_else(|| {
                        format!("Des règles limitent déjà le port SSH {port}, et le panel ignore depuis quelle adresse il se connecte.")
                    })?;

                    Some(address.into())
                } else {
                    None
                };
                let rule = Rule::incoming(Action::Allow, Protocol::Tcp, Some((*port).into()), source)
                    .with_comment(Some(PANEL_COMMENT));

                Ok((is_restricted, rule))
            })
            .collect()
    }

    fn ufw(&self) -> Result<&Ufw, String> {
        match &self.tool {
            Tool::Ufw(ufw) => Ok(ufw),
            Tool::Firewalld { .. } => Err("Ce serveur utilise firewalld, que le panel ne modifie pas.".to_owned()),
            Tool::None => Err("ufw n'est pas installé sur ce serveur.".to_owned()),
        }
    }

    fn accepts_family(&self, ufw: &Ufw, network: Option<Network>) -> Result<(), String> {
        if network.is_some_and(|network| network.is_ipv6()) && !ufw.has_ipv6 {
            return Err("ufw ne gère pas l'IPv6 sur ce serveur : actif, il bloque déjà tout l'IPv6.".to_owned());
        }

        Ok(())
    }
}

impl Endpoint {
    pub fn protocol(self) -> Protocol {
        if self.is_udp { Protocol::Udp } else { Protocol::Tcp }
    }
}

impl std::str::FromStr for Endpoint {
    type Err = rules::Malformed;

    /// "443/tcp"
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (port, protocol) = text.split_once('/').ok_or(rules::Malformed)?;
        let ports: Ports = port.parse()?;
        let is_udp = match protocol {
            "tcp" => false,
            "udp" => true,
            _ => return Err(rules::Malformed),
        };

        if ports.is_range() {
            return Err(rules::Malformed);
        }

        Ok(Self {
            port: ports.first,
            is_udp,
        })
    }
}

impl PanelAccess {
    fn is_let_in(&self, policy: Policy, rules: &[Rule]) -> bool {
        self.is_agent || self.ports.iter().all(|port| self.enters_by(*port, policy, rules))
    }

    /// Follow the rules in order, as the server does. A rule about an interface or an address of the server
    /// may let the panel in: it gets the benefit of the doubt, and `guarded_change` the last word.
    fn enters_by(&self, port: u16, policy: Policy, rules: &[Rule]) -> bool {
        rules
            .iter()
            .filter(|rule| rule.is_incoming() && rule.covers_port(port, &Protocol::Tcp))
            .filter(|rule| rule.is_simple() || rule.action.lets_in())
            .find(|rule| match (rule.source, self.address) {
                (None, Some(address)) => rule.is_for(address.is_ipv6()),
                (None, None) => true,
                (Some(source), Some(address)) => source.contains(address),
                (Some(_), None) => false,
            })
            .map_or(policy == Policy::Allow, |rule| rule.action.lets_in())
    }
}

/// Who gets in by a port, for one family of addresses.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reach {
    pub is_everyone: bool,
    /// A rule too particular for the panel has its say.
    pub is_uncertain: bool,
}

impl Ufw {
    /// Once ufw is active.
    pub fn reach(&self, endpoint: Endpoint, ipv6: bool) -> Reach {
        if ipv6 && !self.has_ipv6 {
            return Reach::default();
        }

        let mut reach = Reach::default();

        for rule in self.rules.iter().filter(|rule| {
            rule.is_incoming() && rule.is_for(ipv6) && rule.covers_port(endpoint.port, &endpoint.protocol())
        }) {
            if !rule.is_simple() {
                reach.is_uncertain = true;
            } else if rule.source.is_none() {
                reach.is_everyone = rule.action.lets_in();

                return reach;
            }
        }

        reach.is_everyone = self.incoming == Policy::Allow;

        reach
    }
}

impl Ufw {
    /// Whether an earlier rule already decides the opposite for all that this one is about.
    pub fn is_useless(&self, rule: &Rule) -> bool {
        self.rules
            .iter()
            .take_while(|other| *other != rule)
            .filter(|other| other.is_simple() && other.action.lets_in() != rule.action.lets_in())
            .any(|other| {
                other.protocol.covers(&rule.protocol)
                    && covers_source(other, rule)
                    && (other.ports.is_empty()
                        || (!rule.ports.is_empty()
                            && rule.ports.iter().all(|ports| {
                                other
                                    .ports
                                    .iter()
                                    .any(|others| others.first <= ports.first && ports.last <= others.last)
                            })))
            })
    }

    /// Whether an address that is blocked still gets in by some port, which an earlier rule opens.
    pub fn lets_in_before(&self, blocking: &Rule) -> bool {
        self.rules
            .iter()
            .take_while(|other| *other != blocking)
            .any(|other| other.is_simple() && other.action.lets_in() && covers_source(other, blocking))
    }
}

fn covers_source(rule: &Rule, other: &Rule) -> bool {
    (rule.is_ipv4 || !other.is_ipv4)
        && (rule.is_ipv6 || !other.is_ipv6)
        && match (rule.source, other.source) {
            (None, _) => true,
            (Some(source), Some(other)) => source.covers(&other),
            (Some(_), None) => false,
        }
}

/// The rule that would keep a new one, added last, from having any effect.
fn blocker<'a>(rules: &'a [Rule], added: &Rule) -> Option<&'a Rule> {
    rules
        .iter()
        .take_while(|rule| !rule.is_twin_of(added))
        .filter(|rule| rule.is_simple() && !rule.action.lets_in())
        .filter(|rule| rule.protocol.covers(&added.protocol) || added.protocol.covers(&rule.protocol))
        .filter(|rule| match (rule.source, added.source) {
            (None, _) => true,
            (Some(blocked), Some(source)) => blocked.covers(&source),
            (Some(_), None) => false,
        })
        .find(|rule| {
            rule.ports.is_empty()
                || rule.ports.iter().any(|blocked| {
                    added
                        .ports
                        .iter()
                        .any(|ports| blocked.first <= ports.last && ports.first <= blocked.last)
                })
        })
}

fn is_blocked_by(rule: &Rule) -> String {
    format!(
        "Une règle plus ancienne passe avant et bloque : « {} ». Retire-la d'abord.",
        rule.name()
    )
}

fn deletion(rule: &Rule) -> String {
    format!("ufw --force delete {}", rule.clone().with_comment(None).arguments())
}

/// ufw silently skips a rule it is asked to put first when it already has its twin, even one that says the
/// opposite: the twin goes away before.
fn insertion(rules: &[Rule], rule: &Rule, is_first: bool) -> Vec<String> {
    if !is_first {
        return vec![format!("ufw {}", rule.arguments())];
    }

    rules
        .iter()
        .filter(|other| other.is_twin_of(rule))
        .map(deletion)
        .chain([format!("ufw prepend {}", rule.arguments())])
        .collect()
}

/// The rules once ufw has taken a new one: in the place of its twin, if any.
fn with_rule(rules: &[Rule], rule: &Rule, is_first: bool) -> Vec<Rule> {
    let mut rules = rules.to_vec();
    let twin = rules.iter().position(|other| other.is_twin_of(rule));

    match twin {
        Some(twin) if !is_first => rules[twin] = rule.clone(),
        twin => {
            if let Some(twin) = twin {
                rules.remove(twin);
            }
            rules.insert(if is_first { 0 } else { rules.len() }, rule.clone());
        }
    }

    rules
}

#[cfg(test)]
mod tests;
