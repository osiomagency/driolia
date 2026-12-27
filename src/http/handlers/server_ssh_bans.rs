use std::net::IpAddr;

use laravel::prelude::*;
use laravel::validation::ValidRequest;
use laravel::view::View;

use crate::http::pages::ssh_access_panel::{self, Message};
use crate::models::{Server, User};
use crate::services::ssh_access;
use crate::services::ssh_access::fail2ban;
use crate::services::ssh_access::report::Fail2banState;

#[laravel::input]
#[validate(authenticated)]
pub struct BanAddress {
    address: Option<String>,
}

#[laravel::input]
#[validate(authenticated)]
pub struct UnbanAddress {
    #[validate(required)]
    address: IpAddr,
}

/// Keep an address out of SSH.
pub async fn store(
    server: Server,
    Authenticated(user): Authenticated<User>,
    input: ValidRequest<BanAddress>,
) -> laravel::Result<View> {
    let (form, request) = input.into_parts();
    let report = match ssh_access::read(&server).await? {
        Ok(report) => report,
        Err(reason) => return Ok(refused(&reason)),
    };
    let typed = form.address.unwrap_or_default();
    let address = match fail2ban::parse_address(&typed, report.panel_address, request.ip()) {
        Ok(address) => address,
        Err(refusal) => return Ok(refused(&refusal)),
    };

    if report.fail2ban.state != Fail2banState::Watching || report.fail2ban.missing_tool.is_some() {
        return Ok(refused("Fail2ban ne peut rien bloquer sur ce serveur pour l'instant."));
    }

    if report.fail2ban.bans.iter().any(|ban| ban.address == address) {
        return Ok(refused("Cette adresse est déjà bannie."));
    }

    let message = match fail2ban::ban(&server, &user, address).await? {
        Ok(()) => Message::Done(format!("{address} ne peut plus joindre SSH.")),
        Err(reason) => Message::Failed(reason),
    };

    ssh_access_panel::show(&server, Some(message)).await
}

pub async fn destroy(
    server: Server,
    Authenticated(user): Authenticated<User>,
    Valid(form): Valid<UnbanAddress>,
) -> laravel::Result<View> {
    let message = match fail2ban::unban(&server, &user, form.address).await? {
        Ok(()) => Message::Done(format!("{} peut de nouveau joindre SSH.", form.address)),
        Err(reason) => Message::Failed(reason),
    };

    ssh_access_panel::show(&server, Some(message)).await
}

/// The dialog stays open: only its message changes.
fn refused(reason: &str) -> View {
    view("servers.partials.ssh-refusal", data! { reason, clears_key => false })
        .with_headers([("HX-Retarget", "#ssh-ban-refusal"), ("HX-Reswap", "innerHTML")])
}
