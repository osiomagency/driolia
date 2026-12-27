use laravel::auth::Authenticated;
use laravel::prelude::*;

use crate::http::handlers::users;
use crate::models::{AccessEventKind, User};
use crate::services::{access_log, devices};
use crate::support::rights::Rights;

/// Close every session of somebody else's account.
pub async fn destroy(
    Authenticated(current): Authenticated<User>,
    user: User,
    request: Request,
) -> laravel::Result<Redirect> {
    if user.id == current.id {
        laravel::abort!(403, "Tes propres appareils se gèrent dans « Mon compte ».");
    }

    users::ensure_manageable(&Rights::now(&current).await?, &user).await?;

    let count = devices::close_all_but(&user, None).await?;

    if count > 0 {
        let detail = format!("Tous ({count}), par {}", current.email);
        access_log::record(&user, AccessEventKind::DeviceSignedOut, Some(&detail), &request).await?;
    }

    let status = match count {
        0 => format!("{} n'est connecté nulle part.", user.name),
        1 => format!("{} : un appareil déconnecté.", user.name),
        _ => format!("{} : {count} appareils déconnectés.", user.name),
    };

    Ok(redirect!(users::index).with("status", status))
}
