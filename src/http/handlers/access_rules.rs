//! What everybody has to do to enter the panel, and from where.

use std::collections::HashSet;

use laravel::auth::Authenticated;
use laravel::db::Json;
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::validation::invalid;
use laravel::view::View;
use serde::Serialize;

use crate::models::{AccessEventKind, AccessRules, Passkey, SignInLevel, User};
use crate::services::access_alerts::{self, Reach};
use crate::services::passkeys::Site;
use crate::services::{access_log, panel_access, session_rules};
use crate::support::networks;
use crate::support::rights::Rights;
use crate::support::visit::Visit;

const LEVELS: [SignInLevel; 3] = [SignInLevel::Password, SignInLevel::TwoSteps, SignInLevel::Passkey];

#[laravel::input]
#[validate(authenticated)]
pub struct Rules {
    #[validate(required.message("Choisis un niveau."), invalid = "Choisis un niveau.")]
    sign_in: SignInLevel,
    #[validate(
        required.message("Choisis une durée."),
        invalid = "Choisis une durée de la liste.",
    )]
    idle_minutes: i64,
    #[validate(max_length(6000).message("La liste est trop longue."))]
    allowed_networks: Option<String>,
    #[serde(default)]
    warns_of_new_devices: bool,
}

#[derive(Serialize)]
struct Level {
    name: SignInLevel,
    label: &'static str,
    effect: &'static str,
    /// Whether the account looking at the page may ask it of everybody.
    is_open: bool,
    /// What it lacks, when it may not.
    missing: &'static str,
    /// How many accounts do not have what it takes yet.
    concerned: usize,
}

/// What each account can sign in with, today.
struct Means {
    with_passkey: HashSet<i64>,
}

impl Means {
    async fn read() -> laravel::Result<Self> {
        Ok(Self {
            with_passkey: accounts_with_a_passkey().await?,
        })
    }

    fn satisfy(&self, user: &User, level: SignInLevel) -> bool {
        let has_passkey = self.with_passkey.contains(&user.id);

        match level {
            SignInLevel::Password => true,
            SignInLevel::TwoSteps => has_passkey || user.has_two_factor(),
            SignInLevel::Passkey => has_passkey,
        }
    }
}

/// The ids of the accounts that have a passkey for the address of this panel.
async fn accounts_with_a_passkey() -> laravel::Result<HashSet<i64>> {
    let Ok(site) = Site::current() else {
        return Ok(HashSet::new());
    };
    let passkeys = Passkey::query().filter(Passkey::rp_id.eq(site.rp_id)).get().await?;

    Ok(passkeys.into_iter().map(|passkey| passkey.user_id).collect())
}

pub async fn edit(Authenticated(user): Authenticated<User>, rights: Rights, visit: Visit) -> laravel::Result<View> {
    let rules = AccessRules::current().await?;
    let current_level = rules.as_ref().map(|rules| rules.sign_in).unwrap_or_default();
    let means = Means::read().await?;
    let users: Vec<User> = User::query()
        .get()
        .await?
        .into_iter()
        .filter(panel_access::still_allows)
        .collect();
    let levels: Vec<_> = LEVELS
        .into_iter()
        .map(|level| Level {
            name: level,
            label: label(level),
            effect: match level {
                SignInLevel::Password => "Chacun choisit s'il ajoute une protection à son compte.",
                SignInLevel::TwoSteps => {
                    "Un mot de passe volé ne suffit plus : il faut aussi un code, ou une clé d'accès."
                }
                SignInLevel::Passkey => "Plus aucun mot de passe n'ouvre le panel, un faux site ne peut rien voler.",
            },
            is_open: level <= current_level || means.satisfy(&user, level),
            missing: match level {
                SignInLevel::Passkey => "Ajoute d'abord une clé d'accès à ton compte.",
                _ => "Active d'abord la double authentification ou une clé d'accès sur ton compte.",
            },
            concerned: users.iter().filter(|user| !means.satisfy(user, level)).count(),
        })
        .collect();

    Ok(view(
        "access.rules",
        data! {
            levels,
            sign_in => current_level,
            idle_minutes => rules.as_ref().map_or(AccessRules::DEFAULT_IDLE_MINUTES, |rules| rules.idle_minutes),
            idle_choices => session_rules::IDLE_CHOICES,
            max_days => session_rules::MAX_DAYS,
            networks => rules.as_ref().map(|rules| rules.allowed_networks.join("\n")).unwrap_or_default(),
            warns_of_new_devices => rules.as_ref().is_none_or(|rules| rules.warns_of_new_devices),
            may_change => rights.is_admin(),
            ip => visit.ip.to_string(),
            hides_visitors => hides_visitors(&visit),
            reach => match access_alerts::reach().await? {
                Reach::Ready => "ready",
                Reach::CriticalOnly => "critical_only",
                Reach::NoChannel => "no_channel",
            },
        },
    ))
}

/// The rules hold for the administrators too: only one of them may change them.
pub async fn update(
    Authenticated(user): Authenticated<User>,
    visit: Visit,
    Valid(form): Valid<Rules>,
) -> laravel::Result<Redirect> {
    let user = User::find_or_fail(user.id).await?;

    if !user.is_admin() {
        laravel::abort!(403, "Seul un administrateur peut changer les règles de connexion.");
    }

    if !session_rules::IDLE_CHOICES
        .iter()
        .any(|(minutes, _)| *minutes == form.idle_minutes)
    {
        invalid!(idle_minutes => "Choisis une durée de la liste.");
    }

    let networks = match networks::parse_list(form.allowed_networks.as_deref().unwrap_or_default()) {
        Ok(networks) => networks,
        Err(reason) => invalid!(allowed_networks => reason),
    };

    if !networks.is_empty() {
        if hides_visitors(&visit) {
            invalid!(allowed_networks => "Le panel ne voit pas l'adresse des visiteurs : renseigne d'abord PANEL_TRUSTED_PROXIES.");
        }

        if !networks::contain(&networks, visit.ip) {
            invalid!(allowed_networks => format!(
                "Ton adresse actuelle, {}, n'est pas dans la liste : tu ne pourrais plus revenir.",
                visit.ip
            ));
        }
    }

    let allowed_networks: Vec<String> = networks.iter().map(networks::describe).collect();
    let before = AccessRules::current().await?;
    let level_before = before.as_ref().map(|rules| rules.sign_in).unwrap_or_default();

    if form.sign_in > level_before && !Means::read().await?.satisfy(&user, form.sign_in) {
        invalid!(sign_in => "Ton propre compte ne remplit pas encore cette condition.");
    }

    let changes = changes(before.as_ref(), &form, &allowed_networks);

    if changes.is_empty() {
        return Ok(redirect!(edit).with("status", "Rien n'a changé."));
    }

    if let Some(mut rules) = before {
        update!(rules {
            sign_in: form.sign_in,
            idle_minutes: form.idle_minutes,
            allowed_networks: Json(allowed_networks),
            warns_of_new_devices: form.warns_of_new_devices,
        })
        .await?;
    } else {
        create!(AccessRules {
            sign_in: form.sign_in,
            idle_minutes: form.idle_minutes,
            allowed_networks: Json(allowed_networks),
            warns_of_new_devices: form.warns_of_new_devices,
        })
        .await?;
    }

    access_log::write(&user, AccessEventKind::RulesChanged, Some(&changes.join(", ")), &visit).await?;

    Ok(redirect!(edit).with("status", "Règles enregistrées. Elles s'appliquent tout de suite."))
}

/// What changed, in words, for the log and the warning.
fn changes(before: Option<&AccessRules>, form: &Rules, networks: &[String]) -> Vec<String> {
    let mut changes = Vec::new();

    if before.map(|rules| rules.sign_in).unwrap_or_default() != form.sign_in {
        changes.push(format!("niveau « {} »", label(form.sign_in).to_lowercase()));
    }

    if before.map_or(AccessRules::DEFAULT_IDLE_MINUTES, |rules| rules.idle_minutes) != form.idle_minutes {
        changes.push(format!(
            "session inutilisée fermée après {}",
            session_rules::describe(form.idle_minutes)
        ));
    }

    if before.map_or(&[][..], |rules| &rules.allowed_networks[..]) != networks {
        changes.push(match networks.len() {
            0 => "toutes les adresses autorisées".to_owned(),
            1 => "une adresse autorisée".to_owned(),
            count => format!("{count} adresses autorisées"),
        });
    }

    if before.is_none_or(|rules| rules.warns_of_new_devices) != form.warns_of_new_devices {
        changes.push(if form.warns_of_new_devices {
            "alerte pour un nouvel appareil".to_owned()
        } else {
            "plus d'alerte pour un nouvel appareil".to_owned()
        });
    }

    changes
}

/// Whether everybody seems to come from the machine of the panel: a proxy stands in front that it was not told about,
/// and a list of addresses would then let in all of them or none.
fn hides_visitors(visit: &Visit) -> bool {
    visit.ip.is_loopback() && !networks::is_local_name(&panel_access::own_host())
}

fn label(level: SignInLevel) -> &'static str {
    match level {
        SignInLevel::Password => "Mot de passe",
        SignInLevel::TwoSteps => "Deux étapes",
        SignInLevel::Passkey => "Clé d'accès seulement",
    }
}
