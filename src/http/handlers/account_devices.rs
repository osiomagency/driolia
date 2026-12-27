//! The browsers signed in to one's own account.

use laravel::auth::Authenticated;
use laravel::prelude::*;
use laravel::validation::InvalidInput;
use laravel::view::View;

use crate::models::{AccessEventKind, AccessRules, User};
use crate::services::{access_log, devices, session_rules};

#[laravel::input]
pub struct Closing {
    /// The reference of a session, or none to close all the others.
    device: Option<String>,
}

pub async fn index(Authenticated(user): Authenticated<User>, session: Session) -> laravel::Result<View> {
    let devices = devices::open_sessions(&user, &session.id()).await?;

    Ok(view(
        "account.devices",
        data! {
            devices,
            idle => session_rules::describe(AccessRules::idle_limit().await?),
            max_days => session_rules::MAX_DAYS,
        },
    ))
}

pub async fn destroy(
    Authenticated(user): Authenticated<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Redirect> {
    let Closing { device } = request.parse()?;
    let page = redirect!(index);

    let Some(reference) = device else {
        let count = devices::close_all_but(&user, Some(&session.id())).await?;

        if count > 0 {
            let detail = format!("Tous les autres ({count})");
            access_log::record(&user, AccessEventKind::DeviceSignedOut, Some(&detail), &request).await?;
        }

        return Ok(page.with("status", "Tes autres appareils sont déconnectés."));
    };

    if reference == devices::reference(&session.id()) {
        let mut errors = InvalidInput::new();
        errors.add("connection", "Pour fermer cet appareil-ci, utilise « Se déconnecter ».");

        return Ok(page.with_errors(errors));
    }

    let Some(browser) = devices::close(&user, &reference).await? else {
        return Ok(page.with("status", "Cet appareil était déjà déconnecté."));
    };
    access_log::record(&user, AccessEventKind::DeviceSignedOut, Some(&browser), &request).await?;

    Ok(page.with("status", format!("Appareil déconnecté : {browser}.")))
}
