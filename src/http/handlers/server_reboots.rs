use laravel::prelude::*;
use laravel::validation::InvalidInput;

use crate::models::{Server, User};
use crate::services::{server_commander, server_inventory};

/// Schedule a reboot one minute from now, which leaves time to cancel it with `shutdown -c`.
pub async fn store(server: Server, Authenticated(user): Authenticated<User>) -> laravel::Result<Redirect> {
    let command = server_commander::privileged(&server, "shutdown -r +1");

    let failure = match server_commander::run(&server, Some(&user), &command, None).await? {
        Ok(result) if result.is_successful() => {
            return Ok(Redirect::back().with("status", format!("{} redémarrera dans une minute.", server.name)));
        }
        Ok(result) => format!(
            "Le redémarrage n'a pas pu être programmé : {}",
            server_inventory::reason(&result)
        ),
        Err(error) => error.to_string(),
    };

    let mut errors = InvalidInput::new();
    errors.add("connection", failure);

    Ok(Redirect::back().with_errors(errors))
}
