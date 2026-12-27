use laravel::console::{Console, command};

use crate::models::PanelUpdates;
use crate::services::panel_updates;

/// Look for a new version of the panel, once a day, without installing it.
#[command("panel:updates")]
pub async fn check_panel_updates(console: &mut Console) -> laravel::Result<()> {
    let mut updates = PanelUpdates::current_or_new().await?;

    if !panel_updates::is_due(&updates) {
        console.line("Rien à vérifier pour l'instant.");

        return Ok(());
    }

    panel_updates::check(&mut updates).await?;

    match (&updates.error, updates.latest_version) {
        (Some(reason), _) => console.error(reason),
        (None, Some(version)) => console.line(format!("Dernière version publiée : {version}.")),
        (None, None) => console.line("Aucune version publiée."),
    }

    Ok(())
}
