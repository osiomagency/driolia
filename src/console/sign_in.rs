use laravel::console::{Console, command};
use laravel::model::update;

use crate::models::{AccessRules, SignInLevel};
use crate::support::panel_command::panel_command;

/// Let every account sign in with a password again, when the rule of the panel keeps its owner out.
#[command("panel:reset-sign-in")]
pub async fn reset_sign_in(console: &mut Console) -> laravel::Result<()> {
    let Some(mut rules) = AccessRules::current()
        .await?
        .filter(|rules| rules.sign_in != SignInLevel::Password)
    else {
        console.line("Le panel accepte déjà un simple mot de passe.");

        return Ok(());
    };

    update!(rules {
        sign_in: SignInLevel::Password
    })
    .await?;

    console.success("Le panel accepte de nouveau un simple mot de passe.");
    console.line("Les comptes qui refusent le leur, ou qui ont une application de codes, gardent leur réglage.");
    console.line(format!("Pour l'un d'eux : {}", panel_command("panel:user <adresse>")));

    Ok(())
}
