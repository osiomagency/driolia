//! What the tab "Accès SSH" of a server shows. It is read from the server each time.

use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::view::View;
use serde::Serialize;

use crate::models::Server;
use crate::services::ssh_access::public_key::AuthorizedKey;
use crate::services::ssh_access::report::{Account, Fail2ban, Fail2banState, FileKind, Report};
use crate::services::ssh_access::sign_in_rules::{self, PasswordRule, RootRule, SignInRules};
use crate::services::ssh_access::{self, is_locked, panel_key};
use crate::support::format;

/// What an action has to say above the panel.
pub enum Message {
    Done(String),
    Failed(String),
    /// These accounts would have no way in any more: nothing is done before the person says so.
    Confirm {
        rules: SignInRules,
        locked_out: Vec<String>,
    },
}

#[derive(Default, Serialize)]
struct Panel {
    server_id: i64,
    server_name: String,
    notice: Option<String>,
    failure: Option<String>,
    confirmation: Option<Confirmation>,
    state: Option<State>,
    /// None when sshd is missing or does not answer: nothing can be said about its accounts.
    access: Option<Access>,
    fail2ban: Option<Fail2banRow>,
    facts: Vec<(&'static str, String)>,
    sessions: Vec<SessionRow>,
    sign_ins: Vec<SignInRow>,
}

#[derive(Serialize)]
struct Confirmation {
    accounts: String,
    is_plural: bool,
    passwords: PasswordRule,
    root: RootRule,
}

#[derive(Serialize)]
struct State {
    title: &'static str,
    text: String,
    level: Option<&'static str>,
    /// Whether the main action is to refuse passwords.
    offers_keys_only: bool,
}

#[derive(Serialize)]
struct Access {
    accounts: Vec<AccountRow>,
    has_more_accounts: bool,
    key_count: usize,
    passwords: PasswordRule,
    root: RootRule,
    root_label: &'static str,
    root_choices: Vec<(RootRule, &'static str)>,
    root_hint: Option<&'static str>,
    /// Why the rules cannot be changed from the panel.
    obstacle: Option<&'static str>,
    /// Whether the server will name accounts before it refuses passwords.
    locks_out: bool,
}

#[derive(Serialize)]
struct AccountRow {
    name: String,
    /// "par clé ou mot de passe".
    way_in: &'static str,
    is_open: bool,
    keys: Vec<KeyRow>,
    can_receive: bool,
    /// What the panel cannot do with its files, or what sshd ignores in them.
    remarks: Vec<String>,
}

#[derive(Serialize)]
struct KeyRow {
    name: String,
    label: String,
    fingerprint: String,
    options: Option<String>,
    is_authority: bool,
    is_weak: bool,
    is_panel: bool,
    is_locked: bool,
    can_be_removed: bool,
    /// What is asked before it is removed.
    question: String,
}

#[derive(Serialize)]
struct Fail2banRow {
    state: &'static str,
    bans: Vec<BanRow>,
    failure_count: u64,
    ban_duration: Option<String>,
    missing_tool: Option<&'static str>,
    can_be_set_up: bool,
}

#[derive(Serialize)]
struct BanRow {
    address: String,
    since: Option<Timestamp>,
    until: Option<Timestamp>,
}

#[derive(Serialize)]
struct SessionRow {
    account: String,
    address: String,
    since: Option<Timestamp>,
}

#[derive(Serialize)]
struct SignInRow {
    account: String,
    address: String,
    at: Timestamp,
    /// The name of the key, or how the account was opened.
    with: String,
}

/// Read the server, then show it under what the last action has to say.
pub async fn show(server: &Server, message: Option<Message>) -> laravel::Result<View> {
    let (report, unreachable) = match ssh_access::read(server).await? {
        Ok(report) => (Some(report), None),
        Err(reason) => (None, Some(reason)),
    };
    let mut panel = report.map(|report| Panel::of(server, &report)).unwrap_or_default();

    panel.server_id = server.id;
    panel.server_name.clone_from(&server.name);
    // The action explains more than the reading that failed after it.
    panel.failure = unreachable;

    match message {
        Some(Message::Done(notice)) => panel.notice = Some(notice),
        Some(Message::Failed(failure)) => panel.failure = Some(failure),
        Some(Message::Confirm { rules, locked_out }) => {
            panel.confirmation = Some(Confirmation {
                is_plural: locked_out.len() > 1,
                accounts: enumeration(&locked_out),
                passwords: rules.passwords,
                root: rules.root,
            });
        }
        None => {}
    }

    Ok(view("servers.partials.ssh-access", panel))
}

impl Panel {
    fn of(server: &Server, report: &Report) -> Self {
        let access = Access::of(server, report);

        Self {
            state: Some(State::of(report, access.as_ref())),
            access,
            fail2ban: report.has_sshd.then(|| Fail2banRow::of(&report.fail2ban)),
            facts: facts(report),
            sessions: report
                .sessions
                .iter()
                .map(|session| SessionRow {
                    account: session.account.clone(),
                    address: session.address.clone(),
                    since: session.since,
                })
                .collect(),
            sign_ins: report
                .sign_ins
                .iter()
                .map(|sign_in| SignInRow {
                    account: sign_in.account.clone(),
                    address: sign_in.address.clone(),
                    at: sign_in.at,
                    with: match &sign_in.fingerprint {
                        None => "mot de passe".to_owned(),
                        Some(fingerprint) => report
                            .key_name(fingerprint)
                            .map_or_else(|| "clé retirée depuis".to_owned(), |name| format!("clé {name}")),
                    },
                })
                .collect(),
            ..Self::default()
        }
    }
}

impl State {
    fn of(report: &Report, access: Option<&Access>) -> Self {
        let state = |title, text: String, level| Self {
            title,
            text,
            level,
            offers_keys_only: false,
        };

        if !report.has_sshd {
            return state(
                "SSH n'est pas installé sur ce serveur",
                "Personne ne peut y entrer par là. Le panel passe par son agent.".to_owned(),
                None,
            );
        }

        if let Some(problem) = &report.problem {
            return state(
                "La configuration de SSH est invalide",
                format!("Au prochain redémarrage, SSH ne démarrera plus. sshd dit : {problem}"),
                Some("bad"),
            );
        }

        let Some(access) = access else {
            return state(
                "Les règles de connexion n'ont pas pu être lues",
                "sshd n'a pas répondu. Recharge la page.".to_owned(),
                Some("warn"),
            );
        };

        if access.passwords == PasswordRule::Refused {
            return state(
                "Connexion par clé seulement",
                "Deviner un mot de passe ne sert à rien : il faut une des clés ci-dessous.".to_owned(),
                Some("ok"),
            );
        }

        let exposed: Vec<_> = report
            .accounts
            .iter()
            .filter(|account| account.accepts_password())
            .map(|account| account.name.clone())
            .collect();
        let text = if exposed.is_empty() {
            "Aucun compte n'a de mot de passe qui marche, mais le prochain créé pourrait en avoir un.".to_owned()
        } else {
            format!(
                "N'importe qui peut essayer de deviner celui de {}.",
                enumeration(&exposed)
            )
        };

        Self {
            title: "Les mots de passe sont acceptés",
            text,
            level: Some("warn"),
            offers_keys_only: access.obstacle.is_none(),
        }
    }
}

impl Access {
    fn of(server: &Server, report: &Report) -> Option<Self> {
        let rules = SignInRules::of(report)?;
        let accounts: Vec<_> = report
            .accounts
            .iter()
            .map(|account| AccountRow::of(server, account))
            .collect();
        let panel_is_root = !server.connection.is_agent() && !server.needs_sudo();
        let root_choices = [
            RootRule::KeyOnly,
            RootRule::Refused,
            RootRule::Allowed,
            RootRule::ForcedCommands,
        ]
        .into_iter()
        .filter(|choice| match choice {
            RootRule::Refused => !panel_is_root,
            RootRule::ForcedCommands => rules.root == RootRule::ForcedCommands,
            _ => true,
        })
        .map(|choice| (choice, choice.label()))
        .collect();
        let keys_only = SignInRules {
            passwords: PasswordRule::Refused,
            root: rules.root,
        };

        Some(Self {
            key_count: accounts.iter().map(|account| account.keys.len()).sum(),
            accounts,
            has_more_accounts: report.has_more_accounts,
            passwords: rules.passwords,
            root: rules.root,
            root_label: rules.root.label(),
            root_choices,
            root_hint: panel_is_root.then_some("Le panel entre en root : le refuser le couperait de ce serveur."),
            obstacle: sign_in_rules::obstacle(report),
            locks_out: !ssh_access::locked_out(server, report, keys_only).is_empty(),
        })
    }
}

impl AccountRow {
    fn of(server: &Server, account: &Account) -> Self {
        // The same key twice, or in two files, is one key: removing it removes them all.
        let mut keys: Vec<KeyRow> = Vec::new();

        for key in account.keys() {
            if keys.iter().all(|row| row.fingerprint != key.key.fingerprint) {
                keys.push(KeyRow::of(server, account, key));
            }
        }

        let by_key = account.accepts_keys() && (!keys.is_empty() || account.rules.has_other_keys());
        let way_in = match (by_key, account.accepts_password()) {
            (true, true) => "entre par clé ou mot de passe",
            (true, false) => "entre par clé",
            (false, true) => "entre par mot de passe",
            (false, false) => "ne peut pas entrer",
        };
        let mut remarks = Vec::new();

        for file in &account.files {
            match file.kind {
                FileKind::Link => remarks.push(format!(
                    "{} passe par un lien symbolique : le panel le lit sans y écrire.",
                    file.path
                )),
                FileKind::Large => remarks.push(format!("{} est trop gros pour être lu en entier.", file.path)),
                FileKind::File | FileKind::Absent => {}
            }

            match file.unreadable_count() {
                0 => {}
                1 => remarks.push(format!("Une ligne de {} est illisible : SSH l'ignore.", file.path)),
                count => remarks.push(format!(
                    "{count} lignes de {} sont illisibles : SSH les ignore.",
                    file.path
                )),
            }
        }

        if account.rules.has_other_keys() {
            remarks.push(
                "D'autres clés peuvent ouvrir ce compte : sshd les demande à une commande ou à une autorité."
                    .to_owned(),
            );
        }

        Self {
            name: account.name.clone(),
            way_in,
            is_open: by_key || account.accepts_password(),
            keys,
            can_receive: account.files.first().is_some_and(|file| file.is_editable()),
            remarks,
        }
    }
}

impl KeyRow {
    fn of(server: &Server, account: &Account, key: &AuthorizedKey) -> Self {
        let fingerprint = &key.key.fingerprint;
        let is_panel = panel_key(server).as_ref() == Some(fingerprint);
        let is_last = !account
            .keys()
            .any(|other| other.key.fingerprint != *fingerprint && !is_locked(server, &other.key.fingerprint));
        let name = if key.name.is_empty() {
            "cette clé".to_owned()
        } else {
            format!("la clé « {} »", key.name)
        };
        let consequence = if is_last && !account.accepts_password() && !account.rules.has_other_keys() {
            format!(
                "C'est son dernier accès : plus personne ne pourra ouvrir de session SSH avec le compte {}{}.",
                account.name,
                if has_locked_key(server, account) {
                    ", sauf le panel"
                } else {
                    ""
                }
            )
        } else {
            "Les sessions déjà ouvertes avec elle le restent.".to_owned()
        };

        Self {
            name: key.name.clone(),
            label: key.key.label.clone(),
            fingerprint: fingerprint.clone(),
            options: key.options.clone(),
            is_authority: key.is_authority(),
            is_weak: key.key.is_weak(),
            is_panel,
            is_locked: is_locked(server, fingerprint),
            can_be_removed: !is_locked(server, fingerprint)
                && account
                    .files
                    .iter()
                    .all(|file| file.is_editable() || file.lines_of(fingerprint).is_empty()),
            question: format!("Retirer {name} de {} ? {consequence}", account.name),
        }
    }
}

fn has_locked_key(server: &Server, account: &Account) -> bool {
    account.keys().any(|key| is_locked(server, &key.key.fingerprint))
}

impl Fail2banRow {
    fn of(fail2ban: &Fail2ban) -> Self {
        Self {
            state: match fail2ban.state {
                Fail2banState::Missing => "missing",
                Fail2banState::Stopped => "stopped",
                Fail2banState::Idle => "idle",
                Fail2banState::Watching => "watching",
            },
            bans: fail2ban
                .bans
                .iter()
                .map(|ban| BanRow {
                    address: ban.address.to_string(),
                    since: ban.since,
                    until: ban.until,
                })
                .collect(),
            failure_count: fail2ban.failure_count,
            ban_duration: fail2ban.ban_seconds.filter(|seconds| *seconds >= 60).map(|seconds| {
                let duration = format::duration(seconds);
                let rounded = duration.strip_suffix(" 0 min").or(duration.strip_suffix(" 0 h"));
                rounded.unwrap_or(&duration).to_owned()
            }),
            missing_tool: fail2ban.missing_tool,
            can_be_set_up: fail2ban.can_be_set_up(),
        }
    }
}

/// What the lists do not say.
fn facts(report: &Report) -> Vec<(&'static str, String)> {
    let ports: Vec<_> = report.ports().iter().map(u16::to_string).collect();
    let limit = |name: &'static str| {
        let account = report.accounts.first()?;
        let values: Vec<_> = account.rules.all(name).collect();

        (!values.is_empty()).then(|| values.join(", "))
    };

    [
        (
            if ports.len() > 1 { "Ports" } else { "Port" },
            (!ports.is_empty()).then(|| ports.join(", ")),
        ),
        (
            "Adresse du panel",
            report.panel_address.map(|address| address.to_string()),
        ),
        ("Seuls comptes admis", limit("allowusers")),
        ("Seuls groupes admis", limit("allowgroups")),
        ("Comptes refusés", limit("denyusers")),
        ("Groupes refusés", limit("denygroups")),
    ]
    .into_iter()
    .filter_map(|(term, value)| Some((term, value?)))
    .collect()
}

/// "root, deploy et nina".
fn enumeration(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [name] => name.clone(),
        [names @ .., last] => format!("{} et {last}", names.join(", ")),
    }
}
