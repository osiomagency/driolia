//! Judges what was read on a server, and marks it.
//!
//! The mark starts at 100, and each weak point takes away what its severity costs, see `cost`:
//! - critical, 30: somebody can get in or read everything right now;
//! - warning, 10: a protection is missing, but another one still has to fail;
//! - information, 3: good to know, not urgent. A server may keep a few and still get an A;
//! - not verified, 5: what the panel could not read is a doubt, never a point in favour.
//!
//! One critical point also keeps the mark under `CRITICAL_CEILING`: ten good points do not make up for a
//! database open to the world. The letter only depends on the score, see `letter`. A point that somebody
//! accepted costs nothing.
//!
//! Each area has a mark of its own, worked out the same way except that points cost `AREA_WEIGHT` times more:
//! there are few of them in an area, and a network without a firewall does not deserve an A.
//!
//! The same facts always give the same mark: ages are counted up to the check, not up to now.

use laravel::time::Timestamp;
use serde::Serialize;

use crate::models::{FileRights, Guard, PendingFixes, Reach, SecurityException, SecurityFacts, Server, Severity};
use crate::services::security_audit::sensitive_services::{self, Danger};
use crate::support::{format, posix};

const CRITICAL_CEILING: i64 = 59;
pub const UNVERIFIED_COST: i64 = 5;
const AREA_WEIGHT: i64 = 2;

/// Fixes the server installs by itself are only worth a warning once it had the time to.
const PATIENCE_DAYS: i64 = 3;

/// Known for that long, a flaw is used by everybody.
const LATE_DAYS: i64 = 30;

/// An older list of packages does not say what is missing.
pub const MAX_INDEX_DAYS: i64 = 7;

/// How early the end of the updates of a system is announced.
const NOTICE_DAYS: i64 = 90;

const DAY: i64 = 86_400;

const NEEDS_ROOT: &str = "Il faut les droits root.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    Ssh,
    Network,
    Updates,
    Accounts,
}

impl Area {
    pub const ALL: [Self; 4] = [Self::Ssh, Self::Network, Self::Updates, Self::Accounts];

    pub fn label(self) -> &'static str {
        match self {
            Self::Ssh => "Accès SSH",
            Self::Network => "Réseau",
            Self::Updates => "Mises à jour",
            Self::Accounts => "Comptes",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Mark {
    pub score: i64,
    pub letter: char,
}

impl Mark {
    fn of(severities: impl Iterator<Item = Severity>, unverified: usize, weight: i64) -> Self {
        let severities: Vec<_> = severities.collect();
        let lost: i64 = severities.iter().map(|severity| cost(*severity)).sum();
        let ceiling = if severities.contains(&Severity::Critical) {
            CRITICAL_CEILING
        } else {
            100
        };
        let score = (100 - weight * (lost + UNVERIFIED_COST * unverified as i64)).clamp(0, ceiling);

        Self {
            score,
            letter: letter(score),
        }
    }

    /// The colour of the mark: ok, warn or bad.
    pub fn level(self) -> &'static str {
        match self.letter {
            'A' | 'B' => "ok",
            'C' => "warn",
            _ => "bad",
        }
    }
}

pub fn cost(severity: Severity) -> i64 {
    match severity {
        Severity::Critical => 30,
        Severity::Warning => 10,
        Severity::Info => 3,
    }
}

fn letter(score: i64) -> char {
    match score {
        // Not 90, or a protection that is missing or unknown could still show an A.
        91.. => 'A',
        75.. => 'B',
        60.. => 'C',
        40.. => 'D',
        _ => 'E',
    }
}

/// Something to fix.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Finding {
    /// Names the point for good, for example "firewall" or "service:6379".
    pub point: String,
    pub area: Area,
    pub severity: Severity,
    pub cost: i64,
    pub title: String,
    /// Why it matters.
    pub reason: String,
    pub details: Vec<String>,
    pub remedy: Remedy,
    /// What an exception covers. Another account or another package is another risk.
    #[serde(skip)]
    pub subjects: Vec<String>,
}

/// How to fix it: a tab of the page of the server, or a piece of advice with a command to copy.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Remedy {
    /// The tab and the text of the link.
    pub tab: Option<(&'static str, &'static str)>,
    pub advice: Option<String>,
    pub command: Option<String>,
    /// Whether a restart of the server is enough, which the page offers.
    pub reboots: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Note {
    pub area: Area,
    pub title: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AreaMark {
    pub label: &'static str,
    pub mark: Mark,
    pub level: &'static str,
    pub findings: usize,
    pub unverified: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Verdict {
    pub mark: Mark,
    pub areas: Vec<AreaMark>,
    /// The most serious first.
    pub findings: Vec<Finding>,
    pub accepted: Vec<Finding>,
    pub unverified: Vec<Note>,
    pub passed: Vec<Note>,
}

impl Verdict {
    pub fn of(server: &Server, facts: &SecurityFacts, checked_at: Timestamp, exceptions: &[SecurityException]) -> Self {
        let points = Points::judge(server, facts, checked_at);
        let is_accepted = |finding: &Finding| {
            exceptions.iter().any(|exception| {
                exception.point == finding.point && exception.covers(finding.severity, &finding.subjects)
            })
        };
        let (accepted, mut findings): (Vec<_>, Vec<_>) = points.findings.into_iter().partition(is_accepted);
        findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));

        let areas = Area::ALL
            .into_iter()
            .map(|area| {
                let own: Vec<_> = findings.iter().filter(|finding| finding.area == area).collect();
                let unverified = points.unverified.iter().filter(|note| note.area == area).count();
                let mark = Mark::of(own.iter().map(|finding| finding.severity), unverified, AREA_WEIGHT);

                AreaMark {
                    label: area.label(),
                    mark,
                    level: mark.level(),
                    findings: own.len(),
                    unverified,
                }
            })
            .collect();

        Self {
            mark: Mark::of(
                findings.iter().map(|finding| finding.severity),
                points.unverified.len(),
                1,
            ),
            areas,
            findings,
            accepted,
            unverified: points.unverified,
            passed: points.passed,
        }
    }

    pub fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count()
    }
}

/// Goes through the points one by one.
struct Points<'a> {
    server: &'a Server,
    now: i64,
    findings: Vec<Finding>,
    unverified: Vec<Note>,
    passed: Vec<Note>,
}

/// What a finding says, before the area and the cost are added to it.
struct Weakness {
    severity: Severity,
    title: String,
    reason: String,
    details: Vec<String>,
    remedy: Remedy,
    subjects: Vec<String>,
}

impl Weakness {
    fn new(severity: Severity, title: impl Into<String>, reason: impl Into<String>, remedy: Remedy) -> Self {
        Self {
            severity,
            title: title.into(),
            reason: reason.into(),
            details: Vec::new(),
            remedy,
            subjects: Vec::new(),
        }
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.details.push(detail.into());

        self
    }

    /// The accounts, files or packages concerned: shown, and what an exception covers.
    fn about(mut self, label: &str, subjects: &[String]) -> Self {
        if !subjects.is_empty() {
            self.details.push(format!("{label} : {}", listed(subjects)));
        }

        self.subjects.extend_from_slice(subjects);

        self
    }
}

impl<'a> Points<'a> {
    fn judge(server: &'a Server, facts: &SecurityFacts, checked_at: Timestamp) -> Self {
        let mut points = Self {
            server,
            now: checked_at.as_second(),
            findings: Vec::new(),
            unverified: Vec::new(),
            passed: Vec::new(),
        };

        points.ssh(facts);
        points.keys(facts);
        points.guard(facts);
        points.firewall(facts);
        points.services(facts);
        points.fixes(facts);
        points.reboot(facts);
        points.automatic_fixes(facts);
        points.support(facts);
        points.accounts(facts);
        points.files(facts);
        points.sudo(facts);

        points
    }

    fn found(&mut self, area: Area, point: impl Into<String>, weakness: Weakness) {
        self.findings.push(Finding {
            point: point.into(),
            area,
            severity: weakness.severity,
            cost: cost(weakness.severity),
            title: weakness.title,
            reason: weakness.reason,
            details: weakness.details,
            remedy: weakness.remedy,
            subjects: weakness.subjects,
        });
    }

    fn passed(&mut self, area: Area, title: impl Into<String>, detail: impl Into<String>) {
        self.passed.push(Note {
            area,
            title: title.into(),
            detail: detail.into(),
        });
    }

    fn unverified(&mut self, area: Area, title: impl Into<String>, reason: impl Into<String>) {
        self.unverified.push(Note {
            area,
            title: title.into(),
            detail: reason.into(),
        });
    }

    fn ssh(&mut self, facts: &SecurityFacts) {
        let Some(ssh) = &facts.ssh else {
            let reason = if facts.as_root {
                "sshd n'a pas donné ses réglages."
            } else {
                NEEDS_ROOT
            };

            for title in [
                "Mots de passe refusés en SSH",
                "Connexion de root en SSH",
                "Mots de passe vides refusés en SSH",
            ] {
                self.unverified(Area::Ssh, title, reason);
            }

            return;
        };

        if !ssh.is_installed {
            self.passed(Area::Ssh, "Aucun serveur SSH installé", "");

            return;
        }

        let settings = || Remedy::tab("ssh_access", "Régler l'accès SSH");
        let accounts = ssh.password_accounts.as_deref().unwrap_or_default();
        let others: Vec<_> = accounts.iter().filter(|account| *account != "root").cloned().collect();

        if !ssh.accepts_passwords && accounts.is_empty() {
            self.passed(Area::Ssh, "SSH n'accepte que les clés", "");
        } else if ssh.password_accounts.is_some() && others.is_empty() {
            self.found(
                Area::Ssh,
                "ssh_passwords",
                Weakness::new(
                    Severity::Info,
                    "Les mots de passe sont acceptés en SSH",
                    "Aucun compte ordinaire n'en a pour l'instant, mais le premier créé sera exposé aux robots.",
                    settings(),
                ),
            );
        } else {
            self.found(
                Area::Ssh,
                "ssh_passwords",
                Weakness::new(
                    Severity::Warning,
                    "Les mots de passe sont acceptés en SSH",
                    "Des robots en essaient en continu sur tous les serveurs. Une clé, elle, ne se devine pas.",
                    settings(),
                )
                .about("Comptes concernés", &others),
            );
        }

        if accounts.iter().any(|account| account == "root") {
            self.found(
                Area::Ssh,
                "ssh_root",
                Weakness::new(
                    Severity::Critical,
                    "Root peut se connecter avec un mot de passe",
                    "Son nom est connu de tous : il ne reste qu'un mot de passe à trouver pour avoir tous les droits.",
                    settings(),
                ),
            );
        } else {
            self.passed(Area::Ssh, "Root ne se connecte pas avec un mot de passe", "");
        }

        if ssh.accepts_empty_passwords {
            let has_open_accounts = facts
                .open_accounts
                .as_ref()
                .is_some_and(|accounts| !accounts.is_empty());

            self.found(
                Area::Ssh,
                "ssh_empty_passwords",
                Weakness::new(
                    if has_open_accounts {
                        Severity::Critical
                    } else {
                        Severity::Warning
                    },
                    "SSH accepte les mots de passe vides",
                    "Un compte créé sans mot de passe est alors ouvert à tout le monde.",
                    Remedy::advice("Mets « PermitEmptyPasswords no » dans /etc/ssh/sshd_config ou dans le fichier de /etc/ssh/sshd_config.d qui le règle, puis recharge SSH.")
                        .with_command(self.as_root("sshd -t && systemctl reload ssh")),
                ),
            );
        } else {
            self.passed(Area::Ssh, "SSH refuse les mots de passe vides", "");
        }
    }

    fn keys(&mut self, facts: &SecurityFacts) {
        match &facts.weak_keys {
            None => self.unverified(Area::Ssh, "Solidité des clés autorisées", NEEDS_ROOT),
            Some(keys) if keys.is_empty() => self.passed(Area::Ssh, "Aucune clé autorisée trop faible", ""),
            Some(keys) => {
                let named: Vec<_> = keys
                    .iter()
                    .map(|key| {
                        let comment = if key.comment.is_empty() {
                            String::new()
                        } else {
                            format!(", {}", key.comment)
                        };

                        format!("{} ({} {} bits{comment})", key.account, key.kind, key.bits)
                    })
                    .collect();

                self.found(
                    Area::Ssh,
                    "weak_keys",
                    Weakness::new(
                        Severity::Warning,
                        if keys.len() == 1 {
                            "Une clé autorisée est trop faible".to_owned()
                        } else {
                            format!("{} clés autorisées sont trop faibles", keys.len())
                        },
                        "Une clé RSA de moins de 2048 bits ou DSA peut se calculer. Remplace-la par une clé Ed25519.",
                        Remedy::tab("ssh_access", "Voir les clés"),
                    )
                    .about(if keys.len() == 1 { "Clé" } else { "Clés" }, &named),
                );
            }
        }

        let exposed: Vec<_> = facts.host_keys.iter().filter(|file| !is_private(file)).collect();

        if exposed.is_empty() {
            self.passed(Area::Ssh, "L'identité SSH du serveur est protégée", "");

            return;
        }

        let paths: Vec<_> = exposed.iter().map(|file| file.path.clone()).collect();

        self.found(
            Area::Ssh,
            "host_keys",
            Weakness::new(
                Severity::Warning,
                "Les clés d'identité SSH sont lisibles par d'autres que root",
                "Qui les copie peut se faire passer pour ce serveur. SSH refusera aussi de les utiliser à son prochain démarrage.",
                Remedy::advice("Rends-les à root seul.")
                    .with_command(self.on_files("chown root:root", &paths).and_then(|owner| {
                        let mode = self.on_files("chmod 600", &paths)?;

                        self.as_root(&format!("{owner} && {mode}"))
                    })),
            )
            .about(if exposed.len() == 1 { "Fichier" } else { "Fichiers" }, &with_rights(&exposed)),
        );
    }

    fn guard(&mut self, facts: &SecurityFacts) {
        let title = "Blocage des essais répétés en SSH";
        let (accepts_passwords, slows_attempts) = match &facts.ssh {
            Some(ssh) if !ssh.is_installed => return,
            Some(ssh) => (ssh.accepts_passwords, ssh.slows_attempts),
            None => (true, false),
        };

        match &facts.guard {
            None => self.unverified(Area::Ssh, title, "fail2ban ne répond qu'à root."),
            Some(Guard::Watching(name)) => self.passed(Area::Ssh, title, format!("Par {name}.")),
            Some(guard) => {
                let looks_elsewhere = *guard == Guard::LooksElsewhere;
                let (severity, reason) = if !accepts_passwords {
                    (
                        Severity::Info,
                        "Avec des clés seules le risque est faible : c'est surtout du bruit en moins dans les journaux.",
                    )
                } else if slows_attempts {
                    (
                        Severity::Info,
                        "SSH ralentit déjà ceux qui se trompent, mais ne les bannit pas.",
                    )
                } else {
                    (
                        Severity::Warning,
                        "Un robot peut essayer des mots de passe sans fin et sans être ralenti.",
                    )
                };

                self.found(
                    Area::Ssh,
                    "ssh_guard",
                    Weakness::new(
                        severity,
                        if looks_elsewhere {
                            "fail2ban ne surveille pas SSH"
                        } else {
                            "Rien ne bannit ceux qui forcent l'accès SSH"
                        },
                        reason,
                        Remedy::advice(if looks_elsewhere {
                            "Active la prison sshd de fail2ban."
                        } else {
                            "Installe fail2ban et active sa prison sshd. Sur Debian ou Ubuntu :"
                        })
                        .with_command(self.as_root(
                            "apt-get install -y fail2ban python3-systemd && \
                             printf '[sshd]\\nenabled = true\\nbackend = systemd\\n' > /etc/fail2ban/jail.d/sshd.local && \
                             systemctl enable fail2ban && systemctl restart fail2ban",
                        )),
                    ),
                );
            }
        }
    }

    fn firewall(&mut self, facts: &SecurityFacts) {
        let title = "Pare-feu actif";
        let settings = || Remedy::tab("firewall", "Régler le pare-feu");

        match &facts.firewall {
            None => self.unverified(Area::Network, title, NEEDS_ROOT),
            Some(firewall) if !firewall.filters => self.found(
                Area::Network,
                "firewall",
                Weakness::new(
                    Severity::Warning,
                    "Aucun pare-feu ne filtre les connexions entrantes",
                    "Tout service qui démarre devient joignable de l'extérieur, même installé par erreur.",
                    settings(),
                ),
            ),
            Some(firewall) if firewall.filters_v6 == Some(false) => self.found(
                Area::Network,
                "firewall_ipv6",
                Weakness::new(
                    Severity::Warning,
                    "Le pare-feu ne filtre pas IPv6",
                    "Ce serveur a une adresse IPv6 : ce que le pare-feu ferme en IPv4 reste ouvert par là.",
                    settings(),
                ),
            ),
            Some(firewall) => self.passed(Area::Network, title, format!("{}.", firewall.name)),
        }
    }

    fn services(&mut self, facts: &SecurityFacts) {
        let title = "Aucun service sensible ouvert";
        let Some(services) = &facts.services else {
            self.unverified(Area::Network, title, "Ni ss ni netstat n'ont répondu.");

            return;
        };
        let mut blocked = Vec::new();

        for service in services {
            let Some(sensitive) = sensitive_services::find(service.usual_port) else {
                continue;
            };
            let (name, port) = (sensitive.name, service.port);

            if service.reach == Reach::Blocked {
                blocked.push(format!("{name} (port {port})"));
                continue;
            }

            let danger = match sensitive.danger {
                Danger::Data => "Des robots cherchent ces services sans arrêt, puis volent ou effacent les données.",
                Danger::Control => "Qui y accède peut prendre le contrôle du serveur.",
                Danger::Clear => "Les mots de passe y passent en clair sur le réseau.",
                Danger::LocalNetwork => "Ce service est fait pour un réseau local, pas pour Internet.",
            };
            let weakness = if service.reach == Reach::Open {
                Weakness::new(
                    Severity::Critical,
                    format!("{name} est ouvert à tout le monde, port {port}"),
                    danger,
                    Remedy::default(),
                )
            } else {
                Weakness::new(
                    Severity::Warning,
                    format!("{name} est peut-être ouvert à tout le monde, port {port}"),
                    format!("Le panel n'a pas pu savoir si le pare-feu le protège. {danger}"),
                    Remedy::default(),
                )
            };
            let weakness = match &service.container {
                Some(container) => Weakness {
                    remedy: Remedy::advice(format!(
                        "Publie-le sur le serveur seulement, avec 127.0.0.1:{port}:{} au lieu de {port}:{}, puis recrée le conteneur.",
                        service.usual_port, service.usual_port
                    )),
                    ..weakness
                }
                .detail(format!("Conteneur : {container}"))
                .detail("Docker ouvre ses ports lui-même : ufw et firewalld ne les bloquent pas."),
                None => Weakness {
                    remedy: Remedy {
                        advice: Some(
                            "S'il ne sert qu'à ce serveur, fais-le plutôt écouter sur 127.0.0.1 dans ses réglages."
                                .to_owned(),
                        ),
                        ..Remedy::tab("firewall", "Régler le pare-feu")
                    },
                    ..weakness
                },
            };
            let weakness = if service.process.is_empty() {
                weakness
            } else {
                weakness.detail(format!("Programme : {}", service.process))
            };

            self.found(Area::Network, format!("service:{port}"), weakness);
        }

        if services.len() == blocked.len() {
            self.passed(
                Area::Network,
                title,
                if blocked.is_empty() {
                    String::new()
                } else {
                    format!("Le pare-feu bloque {}.", listed(&blocked))
                },
            );
        }
    }

    fn fixes(&mut self, facts: &SecurityFacts) {
        let title = "Correctifs de sécurité installés";
        let Some(updates) = &facts.updates else {
            self.unverified(
                Area::Updates,
                title,
                "Le panel ne sait distinguer les correctifs de sécurité qu'avec apt.",
            );

            return;
        };

        if updates.packages.is_empty() {
            match updates.index_age {
                Some(age) if age <= MAX_INDEX_DAYS * DAY => self.passed(Area::Updates, title, ""),
                Some(age) => self.unverified(
                    Area::Updates,
                    title,
                    format!(
                        "Le serveur n'a pas cherché de mises à jour depuis {} jours : lance apt-get update.",
                        age / DAY
                    ),
                ),
                None => self.unverified(Area::Updates, title, "Le serveur n'a jamais lancé apt-get update."),
            }

            return;
        }

        self.missing_fixes(updates, facts.installs_fixes_alone == Some(true));
    }

    fn missing_fixes(&mut self, updates: &PendingFixes, installs_alone: bool) {
        let oldest = updates.packages.values().copied().min().unwrap_or(self.now);
        let days = (self.now - oldest).max(0) / DAY;
        let (severity, reason) = if days >= LATE_DAYS {
            (
                Severity::Critical,
                "Ces failles sont publiques depuis longtemps, et les outils pour les utiliser aussi.",
            )
        } else if installs_alone && days < PATIENCE_DAYS {
            (
                Severity::Info,
                if updates.packages.len() == 1 {
                    "Le serveur devrait l'installer seul dans la journée."
                } else {
                    "Le serveur devrait les installer seul dans la journée."
                },
            )
        } else {
            (
                Severity::Warning,
                "Une faille corrigée est une faille connue : elle est vite utilisée contre ceux qui ne l'ont pas installée.",
            )
        };
        let count = updates.packages.len();
        let packages: Vec<_> = updates.packages.keys().cloned().collect();
        let weakness = Weakness::new(
            severity,
            if count == 1 {
                "Un correctif de sécurité attend".to_owned()
            } else {
                format!("{count} correctifs de sécurité attendent")
            },
            reason,
            Remedy::tab("inventory", "Voir les mises à jour"),
        )
        .about(if count == 1 { "Paquet" } else { "Paquets" }, &packages);

        self.found(
            Area::Updates,
            "security_updates",
            if days > 0 {
                weakness.detail(format!("Attend depuis au moins {days} jour{}", plural(days)))
            } else {
                weakness
            },
        );
    }

    fn reboot(&mut self, facts: &SecurityFacts) {
        let title = "Aucun redémarrage en attente";

        match &facts.reboot {
            None => self.unverified(Area::Updates, title, "Le serveur ne dit pas s'il doit redémarrer."),
            Some(reboot) if !reboot.is_needed => self.passed(Area::Updates, title, ""),
            Some(reboot) => {
                let days = reboot.since.map_or(0, |since| (self.now - since).max(0) / DAY);
                let weakness = Weakness::new(
                    Severity::Warning,
                    "Un redémarrage est nécessaire",
                    "Des correctifs sont installés mais pas encore utilisés : l'ancienne version tourne toujours.",
                    Remedy {
                        reboots: true,
                        ..Remedy::default()
                    },
                )
                .about("En attente", &reboot.causes);

                self.found(
                    Area::Updates,
                    "reboot",
                    if days > 0 {
                        weakness.detail(format!("Attendu depuis {days} jour{}", plural(days)))
                    } else {
                        weakness
                    },
                );
            }
        }
    }

    fn automatic_fixes(&mut self, facts: &SecurityFacts) {
        let title = "Correctifs de sécurité automatiques";

        match facts.installs_fixes_alone {
            None => self.unverified(Area::Updates, title, "Le panel ne sait le vérifier qu'avec apt."),
            Some(true) => self.passed(Area::Updates, title, ""),
            Some(false) => self.found(
                Area::Updates,
                "automatic_updates",
                Weakness::new(
                    Severity::Info,
                    "Les correctifs de sécurité ne s'installent pas seuls",
                    "Entre deux passages de ta part, le serveur reste avec ses failles connues.",
                    Remedy::advice("Installe et active unattended-upgrades :").with_command(self.as_root(
                        "apt-get install -y unattended-upgrades && \
                         printf 'APT::Periodic::Update-Package-Lists \"1\";\\nAPT::Periodic::Unattended-Upgrade \"1\";\\n' > /etc/apt/apt.conf.d/20auto-upgrades && \
                         systemctl enable --now apt-daily.timer apt-daily-upgrade.timer",
                    )),
                ),
            ),
        }
    }

    fn support(&mut self, facts: &SecurityFacts) {
        let title = "Système encore suivi";
        let Some(support) = &facts.support else {
            self.unverified(Area::Updates, title, "Le système ne dit pas son nom.");

            return;
        };
        let (system, Some(end)) = (&support.system, support.ends_on) else {
            self.unverified(
                Area::Updates,
                title,
                format!("Le panel ne connaît pas la date de fin de {}.", support.system),
            );

            return;
        };
        let today = Timestamp::from_second(self.now)
            .unwrap_or_default()
            .in_tz("UTC")
            .map_or(end, |now| now.date());
        let days = (end - today).get_days();
        let advice =
            || Remedy::advice("Prévois de passer à la version suivante, ou d'installer un serveur neuf à côté.");

        if days < 0 {
            self.found(
                Area::Updates,
                "support",
                Weakness::new(
                    Severity::Critical,
                    format!("{system} ne reçoit plus de correctifs"),
                    format!(
                        "Son suivi gratuit s'est arrêté le {} : les nouvelles failles y restent ouvertes.",
                        format::day(end)
                    ),
                    advice(),
                ),
            );
        } else if i64::from(days) < NOTICE_DAYS {
            self.found(
                Area::Updates,
                "support",
                Weakness::new(
                    Severity::Info,
                    format!("{system} arrive en fin de vie"),
                    format!("Ses derniers correctifs sont prévus pour le {}.", format::day(end)),
                    advice(),
                ),
            );
        } else {
            self.passed(
                Area::Updates,
                title,
                format!("{system}, jusqu'au {}.", format::day(end)),
            );
        }
    }

    fn accounts(&mut self, facts: &SecurityFacts) {
        match &facts.open_accounts {
            None => self.unverified(Area::Accounts, "Aucun compte sans mot de passe", NEEDS_ROOT),
            Some(accounts) if accounts.is_empty() => {
                self.passed(Area::Accounts, "Aucun compte sans mot de passe", "");
            }
            Some(accounts) => self.found(
                Area::Accounts,
                "open_accounts",
                Weakness::new(
                    Severity::Critical,
                    if accounts.len() == 1 {
                        "Un compte s'ouvre sans mot de passe".to_owned()
                    } else {
                        format!("{} comptes s'ouvrent sans mot de passe", accounts.len())
                    },
                    "N'importe quel programme du serveur peut prendre ce compte et ses droits.",
                    Remedy::advice("Verrouille le mot de passe. Les clés SSH continuent de marcher.")
                        .with_command(self.on_accounts("passwd -l", accounts)),
                )
                .about(if accounts.len() == 1 { "Compte" } else { "Comptes" }, accounts),
            ),
        }

        match &facts.other_roots {
            None => self.unverified(Area::Accounts, "Root est seul à avoir ses droits", "Les comptes n'ont pas pu être lus."),
            Some(accounts) if accounts.is_empty() => {
                self.passed(Area::Accounts, "Root est seul à avoir ses droits", "");
            }
            Some(accounts) => self.found(
                Area::Accounts,
                "other_roots",
                Weakness::new(
                    Severity::Critical,
                    if accounts.len() == 1 {
                        format!("{} a tous les droits de root", accounts[0])
                    } else {
                        format!("{} comptes ont tous les droits de root", accounts.len())
                    },
                    "Un second compte d'UID 0 est souvent la porte de retour d'un intrus.",
                    Remedy::advice("Si tu ne sais pas d'où il vient, considère le serveur comme piraté. Sinon, supprime sa ligne avec vipw, puis avec vipw -s."),
                )
                .about(if accounts.len() == 1 { "Compte" } else { "Comptes" }, accounts),
            ),
        }
    }

    fn files(&mut self, facts: &SecurityFacts) {
        let title = "Fichiers des comptes protégés";

        if facts.files.is_empty() {
            self.unverified(Area::Accounts, title, "Leurs droits n'ont pas pu être lus.");

            return;
        }

        let exposed: Vec<_> = facts.files.iter().filter(|file| !is_protected(file)).collect();

        if exposed.is_empty() {
            self.passed(Area::Accounts, title, "");

            return;
        }

        let fixes: Vec<_> = exposed
            .iter()
            .filter_map(|file| {
                let (group, mode) = match file.path.as_str() {
                    "/etc/passwd" | "/etc/group" => ("root", "644"),
                    "/etc/sudoers" => ("root", "440"),
                    // The families of systems differ here, and the group that each file has says which one this is.
                    _ if file.group == "shadow" => ("shadow", "640"),
                    _ => ("root", "600"),
                };
                let path = std::slice::from_ref(&file.path);
                let owner = self.on_files(&format!("chown root:{group}"), path)?;
                let mode = self.on_files(&format!("chmod {mode}"), path)?;

                Some(format!("{owner} && {mode}"))
            })
            .collect();

        self.found(
            Area::Accounts,
            "files",
            Weakness::new(
                Severity::Critical,
                "Les fichiers des comptes sont mal protégés",
                "Un programme sans droits peut y lire les mots de passe chiffrés, ou s'y donner des droits.",
                Remedy::advice("Remets leurs droits d'origine.").with_command(self.as_root(&fixes.join(" && "))),
            )
            .about(
                if exposed.len() == 1 { "Fichier" } else { "Fichiers" },
                &with_rights(&exposed),
            ),
        );
    }

    fn sudo(&mut self, facts: &SecurityFacts) {
        let title = "sudo demande un mot de passe";
        let Some(sudoers) = &facts.free_sudoers else {
            self.unverified(Area::Accounts, title, NEEDS_ROOT);

            return;
        };
        // The panel needs it on its own account.
        let (own, others): (Vec<_>, Vec<_>) = sudoers
            .iter()
            .cloned()
            .partition(|name| self.server.needs_sudo() && name == self.server.account());

        if others.is_empty() {
            self.passed(
                Area::Accounts,
                title,
                if own.is_empty() {
                    String::new()
                } else {
                    format!("Sauf à {}, le compte du panel, qui en a besoin.", self.server.account())
                },
            );

            return;
        }

        self.found(
            Area::Accounts,
            "sudo",
            Weakness::new(
                Severity::Info,
                "Des comptes deviennent root sans mot de passe",
                "Qui prend un de ces comptes prend tout le serveur.",
                Remedy::advice("Si personne ne s'en sert sans surveillance, retire NOPASSWD des règles de ces comptes. La commande montre où elles sont, visudo les modifie.")
                    .with_command(self.as_root("grep -rn NOPASSWD /etc/sudoers /etc/sudoers.d")),
            )
            .about(
                "Comptes et groupes",
                &others
                    .iter()
                    .map(|name| if name == "ALL" { "tous".to_owned() } else { name.clone() })
                    .collect::<Vec<_>>(),
            ),
        );
    }

    /// A command to copy, for the account of the panel. None when there is nothing safe to propose.
    fn as_root(&self, command: &str) -> Option<String> {
        if command.is_empty() {
            None
        } else if self.server.needs_sudo() {
            Some(format!("sudo sh -c {}", posix::quote(command)))
        } else {
            Some(command.to_owned())
        }
    }

    /// The names come from the server: one that no tool would have made is left out.
    fn on_accounts(&self, command: &str, accounts: &[String]) -> Option<String> {
        let commands: Vec<_> = accounts
            .iter()
            .filter(|account| is_account_name(account))
            .map(|account| format!("{command} {account}"))
            .collect();

        self.as_root(&commands.join(" && "))
    }

    fn on_files(&self, command: &str, paths: &[String]) -> Option<String> {
        let is_plain = |path: &&String| {
            path.starts_with('/')
                && path
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        };
        let paths: Vec<_> = paths.iter().filter(is_plain).map(String::as_str).collect();

        (!paths.is_empty()).then(|| format!("{command} {}", paths.join(" ")))
    }
}

impl Remedy {
    fn tab(tab: &'static str, label: &'static str) -> Self {
        Self {
            tab: Some((tab, label)),
            ..Self::default()
        }
    }

    fn advice(advice: impl Into<String>) -> Self {
        Self::default().with_advice(advice)
    }

    fn with_advice(self, advice: impl Into<String>) -> Self {
        Self {
            advice: Some(advice.into()),
            ..self
        }
    }

    fn with_command(self, command: Option<String>) -> Self {
        Self { command, ..self }
    }
}

fn is_account_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn bits(file: &FileRights) -> i64 {
    i64::from_str_radix(&file.mode, 8).unwrap_or(0o777)
}

/// A key that only its owner reads. Red Hat gives them to a group of its own.
fn is_private(file: &FileRights) -> bool {
    let group_may_read = matches!(file.group.as_str(), "root" | "ssh_keys");

    file.owner == "root" && bits(file) & 0o027 == 0 && (bits(file) & 0o040 == 0 || group_may_read)
}

/// Written by root only and, for those that hold passwords, read by root and the group meant for it.
fn is_protected(file: &FileRights) -> bool {
    let is_written_by_root = file.owner == "root" && bits(file) & 0o022 == 0;
    let is_public = matches!(file.path.as_str(), "/etc/passwd" | "/etc/group" | "/etc/sudoers");
    let is_hidden =
        bits(file) & 0o004 == 0 && (bits(file) & 0o040 == 0 || matches!(file.group.as_str(), "root" | "shadow"));

    is_written_by_root && (is_public || is_hidden)
}

fn with_rights(files: &[&FileRights]) -> Vec<String> {
    files
        .iter()
        .map(|file| format!("{} ({}, {}:{})", file.path, file.mode, file.owner, file.group))
        .collect()
}

/// A few names, then how many are left out.
fn listed(names: &[String]) -> String {
    const SHOWN: usize = 12;

    match names.len().saturating_sub(SHOWN) {
        0 => names.join(", "),
        left => format!("{} et {left} autre{}", names[..SHOWN].join(", "), plural(left as i64)),
    }
}

fn plural(count: i64) -> &'static str {
    if count > 1 { "s" } else { "" }
}
