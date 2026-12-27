use laravel::console::{Console, command};
use laravel::model::create;

use crate::models::{AccessEvent, AccessEventKind, AccessRules, SignInLevel};
use crate::services::{access_log, devices, guess_limits, session_rules};
use crate::support::panel_command::panel_command;

/// Show the sign-in rules of the panel, or go back to those of a new one when they keep you out.
#[command("panel:access")]
pub async fn manage_access(
    console: &mut Console,
    /// Forget the rules and the failed attempts: every address may come back, with a password.
    #[arg(long)]
    reset: bool,
) -> laravel::Result<()> {
    if reset {
        AccessRules::query().delete().await?;
        guess_limits::forget_all().await?;
        create!(AccessEvent {
            kind: AccessEventKind::RulesChanged,
            detail: "Remises à zéro depuis la machine du panel",
            created_at: laravel::now(),
        })
        .await?;

        console.success("Règles de connexion remises à zéro. Rien à redémarrer, tu peux te connecter tout de suite.");
    }

    let rules = AccessRules::current().await?;
    let level = rules.as_ref().map(|rules| rules.sign_in).unwrap_or_default();
    let idle_minutes = rules
        .as_ref()
        .map_or(AccessRules::DEFAULT_IDLE_MINUTES, |rules| rules.idle_minutes);
    let networks = rules
        .as_ref()
        .map(|rules| rules.allowed_networks.join(", "))
        .filter(|networks| !networks.is_empty())
        .unwrap_or_else(|| "toutes".to_owned());
    let warns = rules.is_none_or(|rules| rules.warns_of_new_devices);

    console.line(format!(
        "Connexion : {}",
        match level {
            SignInLevel::Password => "un mot de passe suffit",
            SignInLevel::TwoSteps => "deux étapes pour tout le monde",
            SignInLevel::Passkey => "seulement avec une clé d'accès",
        }
    ));
    console.line(format!(
        "Session inutilisée fermée après : {}",
        session_rules::describe(idle_minutes)
    ));
    console.line(format!("Adresses autorisées : {networks}"));
    console.line(format!(
        "Alerte pour un nouvel appareil : {}",
        if warns { "oui" } else { "non" }
    ));

    if reset {
        console.line(format!(
            "Mot de passe perdu : {}",
            panel_command("panel:user ton@adresse")
        ));
    } else {
        console.line(format!(
            "Ces règles t'empêchent d'entrer : {}",
            panel_command("panel:access --reset")
        ));
    }

    Ok(())
}

/// Delete the old lines of the access log, the sessions that are over and the devices that no longer come.
#[command("access:prune")]
pub async fn prune_access(console: &mut Console) -> laravel::Result<()> {
    let events = access_log::prune().await?;
    let sessions = devices::prune().await?;

    console.success(format!("{events} lignes du journal et {sessions} sessions supprimées."));

    Ok(())
}
