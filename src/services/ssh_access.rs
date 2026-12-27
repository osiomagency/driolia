//! Who can open an SSH session on a server, and how.
//!
//! Every change is prepared from what the server just answered, refused when it would lock somebody out for
//! good, then made by `guarded_change`.

pub mod fail2ban;
mod key_files;
pub mod public_key;
pub mod report;
pub mod sign_in_rules;
mod text;

use crate::models::Server;
use crate::services::guarded_change::GuardedChange;
use crate::services::{server_commander, server_inventory};
use crate::support::posix;

use key_files::Edit;
use public_key::{NewKey, PublicKey};
use report::{Account, KeyFile, Report};
use sign_in_rules::{PasswordRule, RootRule, SignInRules};

const READ: &str = include_str!("ssh_access/read.sh");

/// What the script gets in place of an account or a fingerprint that does not exist.
const NOBODY: &str = "-";
const NO_KEY: &str = "SHA256:-";

/// Ask the server. The error is a sentence for the page.
pub async fn read(server: &Server) -> laravel::Result<Result<Report, String>> {
    let account = if server.connection.is_agent() {
        NOBODY
    } else {
        &server.username
    };
    let panel_key = panel_key(server).unwrap_or_else(|| NO_KEY.to_owned());
    // The connection is only known outside of sudo, which cleans the environment.
    let command = server_commander::privileged(
        server,
        &format!(
            r#"sh -c {} driolia "$SSH_CONNECTION" "$XDG_SESSION_ID" {} {}"#,
            posix::quote(READ),
            posix::quote(account),
            posix::quote(&panel_key)
        ),
    );

    Ok(match server_inventory::read_successfully(server, &command).await? {
        Ok(output) => {
            Report::parse(&output).ok_or_else(|| "Le serveur n'a pas répondu en entier. Recharge la page.".to_owned())
        }
        Err(error) => Err(error.to_string()),
    })
}

/// The fingerprint of the key the panel signs in with.
pub fn panel_key(server: &Server) -> Option<String> {
    PublicKey::of_line(&server.public_key).map(|key| key.fingerprint)
}

/// Whether this key is the one that keeps the panel connected. Behind an agent, it is only a leftover.
pub fn is_locked(server: &Server, fingerprint: &str) -> bool {
    !server.connection.is_agent() && panel_key(server).as_deref() == Some(fingerprint)
}

pub fn addition(report: &Report, account: &str, key: &NewKey) -> Result<GuardedChange, String> {
    let account = known_account(report, account)?;

    if let Some(known) = account
        .keys()
        .find(|known| known.key.fingerprint == key.key.fingerprint)
    {
        let name = if known.name.is_empty() {
            String::new()
        } else {
            format!(" sous le nom « {} »", known.name)
        };

        return Err(format!("Cette clé est déjà autorisée pour {}{name}.", account.name));
    }

    Ok(key_files::change(
        format!("Ajouter une clé SSH à {}", account.name),
        account,
        &[key_files::first(account)?],
        &Edit::Add(&key.line),
    ))
}

pub fn removal(server: &Server, report: &Report, account: &str, fingerprint: &str) -> Result<GuardedChange, String> {
    let account = known_account(report, account)?;

    if is_locked(server, fingerprint) {
        return Err("C'est la clé du panel : la retirer le couperait de ce serveur.".to_owned());
    }

    let files: Vec<&KeyFile> = account
        .files
        .iter()
        .filter(|file| !file.lines_of(fingerprint).is_empty())
        .collect();

    if files.is_empty() {
        return Err(format!("Cette clé n'est plus autorisée pour {}.", account.name));
    }

    for file in &files {
        key_files::ensure_editable(file)?;
    }

    Ok(key_files::change(
        format!("Retirer une clé SSH à {}", account.name),
        account,
        &files,
        &Edit::Remove(fingerprint),
    ))
}

fn known_account<'a>(report: &'a Report, name: &str) -> Result<&'a Account, String> {
    report
        .account(name)
        .ok_or_else(|| "Ce compte n'existe pas sur le serveur, ou ne peut pas ouvrir de session.".to_owned())
}

pub fn rules_change(server: &Server, report: &Report, rules: SignInRules) -> Result<GuardedChange, String> {
    let current = SignInRules::of(report).ok_or("Les règles actuelles de ce serveur n'ont pas pu être lues.")?;

    if let Some(obstacle) = sign_in_rules::obstacle(report) {
        return Err(obstacle.to_owned());
    }

    if rules.root == RootRule::ForcedCommands && current.root != RootRule::ForcedCommands {
        return Err("Cette règle ne se choisit pas depuis le panel.".to_owned());
    }

    if server.connection.is_agent() {
        if !report.accounts.iter().any(|account| opens(server, account, rules)) {
            return Err(
                "Plus personne ne pourrait ouvrir une session SSH sur ce serveur. Ajoute d'abord une clé.".to_owned(),
            );
        }

        return Ok(rules.change(report, None));
    }

    let panel = known_account(report, &server.username)?;

    if panel.uid == 0 && matches!(rules.root, RootRule::Refused | RootRule::ForcedCommands) {
        return Err(
            "Le panel se connecte en root : refuser root le couperait de ce serveur. Fais-le d'abord entrer avec un \
             autre compte, dans les réglages du serveur."
                .to_owned(),
        );
    }

    if rules.passwords == PasswordRule::Refused && !panel_uses_its_key(server, report, panel) {
        return Err(format!(
            "La clé du panel n'est pas dans les clés autorisées de {} : sans mot de passe, il pourrait ne plus entrer.",
            panel.name
        ));
    }

    Ok(rules.change(
        report,
        report.panel_address.map(|address| (panel.name.as_str(), address)),
    ))
}

fn panel_uses_its_key(server: &Server, report: &Report, panel: &Account) -> bool {
    let rules = report.panel_rules.as_ref().unwrap_or(&panel.rules);
    let panel_key = panel_key(server);

    rules.accepts_key(panel.uid)
        && (rules.has_other_keys()
            || panel
                .keys()
                .any(|key| Some(&key.key.fingerprint) == panel_key.as_ref() && !key.is_authority()))
}

/// The accounts that a password opens today, and that nothing would open under these rules.
/// The key of the panel does not count: nobody else holds it.
pub fn locked_out<'a>(server: &Server, report: &'a Report, rules: SignInRules) -> Vec<&'a str> {
    report
        .accounts
        .iter()
        .filter(|account| account.accepts_password() && !opens(server, account, rules))
        // Whoever refuses root knows that root will not get in.
        .filter(|account| account.uid != 0 || rules.root != RootRule::Refused)
        .map(|account| account.name.as_str())
        .collect()
}

/// Whether somebody could still open this account under these rules, with a password or a key of their own.
fn opens(server: &Server, account: &Account, rules: SignInRules) -> bool {
    let is_root = account.uid == 0;
    let by_password = rules.passwords == PasswordRule::Accepted
        && account.has_password
        && (!is_root || rules.root == RootRule::Allowed);
    // Asked as for an ordinary account: the new rule for root replaces the one that was read.
    let by_key = account.rules.accepts_key(1)
        && (!is_root || matches!(rules.root, RootRule::KeyOnly | RootRule::Allowed))
        && has_own_key(server, account);

    by_password || by_key
}

/// Whether the account has a key besides the one of the panel.
fn has_own_key(server: &Server, account: &Account) -> bool {
    let panel_key = panel_key(server);

    account
        .keys()
        .any(|key| Some(&key.key.fingerprint) != panel_key.as_ref())
}
