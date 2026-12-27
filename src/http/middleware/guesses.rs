use laravel::auth::TwoFactor;
use laravel::http::{Next, middleware};
use laravel::prelude::*;
use laravel::validation::InvalidInput;

use crate::models::{KnownDevice, User};
use crate::services::guess_limits::Guess;
use crate::services::{access_log, devices, panel_access, session_rules, sign_in_events};
use crate::support::visit::Visit;

#[laravel::input]
struct Given {
    email: Option<String>,
}

/// Slows down whoever tries passwords for hours. The answer is the same whether the account exists or not.
#[middleware]
pub async fn limit_password_guesses(mut request: Request, next: Next) -> laravel::Result<Response> {
    request.load_input().await?;
    let email = match request.parse::<Given>() {
        Ok(Given { email: Some(email) }) => panel_access::normalize(&email),
        _ => return Ok(next.run(request).await),
    };

    let user = User::first_where(User::email.eq(&email)).await?;
    let device = known_device(user.as_ref(), &request).await?;
    let visit = Visit::of(&request);
    let response = limit(&email, Some(&email), device, "email", request, next).await?;

    // Those outside of the allow-list are turned away before the framework looks at the password.
    if !panel_access::lists(&email) && !sign_in_events::have_been_noted() {
        access_log::write_refusal(Some(&email), "Adresse hors de PANEL_ALLOWED_EMAILS", &visit).await?;
    }

    Ok(response)
}

/// The same for the codes of the second step, counted for the account whose password was given.
#[middleware]
pub async fn limit_code_guesses(
    two_factor: TwoFactor<User>,
    request: Request,
    next: Next,
) -> laravel::Result<Response> {
    let Some(user) = two_factor.challenged_user().await? else {
        return Ok(next.run(request).await);
    };
    let device = known_device(Some(&user), &request).await?;

    limit(
        &format!("code:{}", user.id),
        Some(&user.email),
        device,
        "code",
        request,
        next,
    )
    .await
}

async fn limit(
    account: &str,
    email: Option<&str>,
    device: Option<KnownDevice>,
    field: &'static str,
    request: Request,
    next: Next,
) -> laravel::Result<Response> {
    let visit = Visit::of(&request);
    let session = request.extension::<Session>().cloned();
    let guess = Guess {
        account,
        network: &visit.network,
        device: device.as_ref(),
    };

    if let Err(minutes) = guess.count().await? {
        access_log::record_refusal(email, "Trop de tentatives", &request).await?;

        let wait = if minutes > 1 {
            format!("{minutes} minutes")
        } else {
            "une minute".to_owned()
        };
        let errors = InvalidInput::new().with(field, format!("Trop de tentatives. Réessaie dans {wait}."));

        return Err(laravel::Error::new(429, errors));
    }

    let response = next.run(request).await;

    if session.is_some_and(|session| session_rules::is_signed_in(&session)) {
        guess.forget().await?;
    }

    Ok(response)
}

/// The same queries whether or not the account exists, so that the delay tells nothing.
async fn known_device(user: Option<&User>, request: &Request) -> laravel::Result<Option<KnownDevice>> {
    let token = request.cookie(devices::COOKIE);

    devices::known(user.map_or(0, |user| user.id), token.as_deref()).await
}
