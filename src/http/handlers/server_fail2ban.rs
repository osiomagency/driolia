use laravel::prelude::*;
use laravel::view::View;

use crate::http::pages::ssh_access_panel::{self, Message};
use crate::models::{Server, User};
use crate::services::ssh_access;
use crate::services::ssh_access::fail2ban;

/// Make fail2ban watch SSH, whatever it lacks to do so.
pub async fn store(server: Server, Authenticated(user): Authenticated<User>) -> laravel::Result<View> {
    let message = match ssh_access::read(&server).await? {
        Err(reason) => Message::Failed(reason),
        Ok(report) if !report.fail2ban.can_be_set_up() => {
            Message::Failed("Le panel ne sait pas installer fail2ban sur ce système.".to_owned())
        }
        Ok(report) => match fail2ban::set_up(&server, &user, &report).await? {
            Ok(()) => Message::Done("Fail2ban surveille SSH.".to_owned()),
            Err(reason) => Message::Failed(reason),
        },
    };

    ssh_access_panel::show(&server, Some(message)).await
}
