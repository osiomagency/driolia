use laravel::http::Streamed;
use laravel::prelude::*;

use crate::http::handlers::server_commands;
use crate::models::{Server, User};
use crate::services::system_updates;

/// Install the pending updates and stream what the package manager says.
pub async fn store(server: Server, Authenticated(user): Authenticated<User>) -> Streamed {
    let command = system_updates::install_command(&server);

    server_commands::stream(server, user, command)
}
