//! What the framework says about sign-ins while a request is handled, noted then written once it is over: only then
//! are the session, the cookies and the visitor all at hand.

use laravel::auth::events::{
    CurrentDeviceLoggedOut, LoggedIn, LoggedOut, LoginFailed, LoginThrottled, PasswordReset, PasswordUpdated,
    TwoFactorChallenged, TwoFactorDisabled, TwoFactorEnabled, TwoFactorFailed, TwoFactorThrottled,
};
use laravel::context;
use laravel::event::{Event, listener};
use laravel::prelude::*;
use serde::{Deserialize, Serialize};

use crate::models::{AccessEventKind, AccessRules, User};
use crate::services::{access_alerts, access_log, devices, session_rules};
use crate::support::visit::Visit;

const NOTES: &str = "access.notes";
/// How the first step was passed, while the second is awaited.
const FIRST_STEP: &str = "access.first_step";

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Note {
    SignedIn {
        user_id: i64,
        is_remembered: bool,
    },
    SecondStepAsked,
    /// The address is what was typed.
    WrongPassword {
        email: String,
    },
    TooManyPasswords {
        email: String,
    },
    WrongCode {
        user_id: i64,
    },
    TooManyCodes {
        user_id: i64,
    },
    Changed {
        user_id: i64,
        kind: AccessEventKind,
        detail: Option<String>,
    },
}

/// Whether the framework said anything about a sign-in during this request.
pub fn have_been_noted() -> bool {
    context::get_hidden::<Vec<Note>>(NOTES).is_some()
}

fn note(note: Note) {
    let mut notes: Vec<Note> = context::get_hidden(NOTES).unwrap_or_default();
    notes.push(note);
    context::add_hidden(NOTES, notes);
}

fn note_change(user: &User, kind: AccessEventKind, detail: Option<&str>) {
    note(Note::Changed {
        user_id: user.id,
        kind,
        detail: detail.map(str::to_owned),
    });
}

#[listener]
pub async fn note_sign_in(event: Event<LoggedIn<User>>) -> laravel::Result<()> {
    note(Note::SignedIn {
        user_id: event.user.id,
        is_remembered: event.remember,
    });

    Ok(())
}

#[listener]
pub async fn note_second_step(_event: Event<TwoFactorChallenged<User>>) -> laravel::Result<()> {
    note(Note::SecondStepAsked);

    Ok(())
}

#[listener]
pub async fn note_wrong_password(event: Event<LoginFailed<User>>) -> laravel::Result<()> {
    note(Note::WrongPassword {
        email: event.login.clone(),
    });

    Ok(())
}

#[listener]
pub async fn note_too_many_passwords(event: Event<LoginThrottled>) -> laravel::Result<()> {
    note(Note::TooManyPasswords {
        email: event.login.clone(),
    });

    Ok(())
}

#[listener]
pub async fn note_wrong_code(event: Event<TwoFactorFailed<User>>) -> laravel::Result<()> {
    note(Note::WrongCode { user_id: event.user.id });

    Ok(())
}

#[listener]
pub async fn note_too_many_codes(event: Event<TwoFactorThrottled<User>>) -> laravel::Result<()> {
    note(Note::TooManyCodes { user_id: event.user.id });

    Ok(())
}

#[listener]
pub async fn note_sign_out(event: Event<LoggedOut<User>>) -> laravel::Result<()> {
    note_change(&event.user, AccessEventKind::SignedOut, None);

    Ok(())
}

#[listener]
pub async fn note_device_sign_out(event: Event<CurrentDeviceLoggedOut<User>>) -> laravel::Result<()> {
    note_change(&event.user, AccessEventKind::SignedOut, None);

    Ok(())
}

#[listener]
pub async fn note_new_password(event: Event<PasswordUpdated<User>>) -> laravel::Result<()> {
    note_change(&event.user, AccessEventKind::PasswordChanged, None);

    Ok(())
}

#[listener]
pub async fn note_password_reset(event: Event<PasswordReset<User>>) -> laravel::Result<()> {
    note_change(&event.user, AccessEventKind::PasswordChanged, Some("Avec un lien"));

    Ok(())
}

#[listener]
pub async fn note_two_factor_enabled(event: Event<TwoFactorEnabled<User>>) -> laravel::Result<()> {
    note_change(&event.user, AccessEventKind::TwoFactorEnabled, None);

    Ok(())
}

#[listener]
pub async fn note_two_factor_disabled(event: Event<TwoFactorDisabled<User>>) -> laravel::Result<()> {
    note_change(&event.user, AccessEventKind::TwoFactorDisabled, None);

    Ok(())
}

/// Write what was noted during this request. Returns the token of the device that signed in, for its cookie.
pub async fn write(
    session: &Session,
    path: &str,
    device_token: Option<String>,
    visit: &Visit,
) -> laravel::Result<Option<String>> {
    let notes: Vec<Note> = context::get_hidden(NOTES).unwrap_or_default();
    let mut new_token = None;

    for note in notes {
        match note {
            Note::SignedIn { user_id, is_remembered } => {
                session_rules::start(session, is_remembered);
                let user = User::find_or_fail(user_id).await?;
                let first_step: Option<String> = session.pull(FIRST_STEP);

                if !access_log::sign_in_is_recorded() {
                    let way = match first_step {
                        Some(first_step) => format!("{first_step} et code"),
                        None => way_in(path).to_owned(),
                    };
                    access_log::write(&user, AccessEventKind::SignedIn, Some(&way), visit).await?;
                }

                let (token, is_new) = devices::remember(&user, device_token.clone(), &session.id()).await?;
                new_token = Some(token);

                // The first account has just been created: there is nobody else to warn.
                if is_new && path != "/register" && AccessRules::warn_of_new_devices().await? {
                    access_alerts::about_a_new_device(&user, visit).await?;
                }
            }
            Note::SecondStepAsked => session.put(FIRST_STEP, way_in(path)),
            Note::WrongPassword { email } => {
                access_log::write_refusal(Some(&email), "Mot de passe refusé", visit).await?;
            }
            Note::TooManyPasswords { email } => {
                access_log::write_refusal(Some(&email), "Trop de tentatives", visit).await?;
            }
            Note::WrongCode { user_id } => {
                let user = User::find_or_fail(user_id).await?;
                access_log::write_refusal(Some(&user.email), "Code refusé", visit).await?;
                access_alerts::about_a_wrong_code(&user, visit).await?;
            }
            Note::TooManyCodes { user_id } => {
                let user = User::find_or_fail(user_id).await?;
                access_log::write_refusal(Some(&user.email), "Trop de codes essayés", visit).await?;
            }
            Note::Changed { user_id, kind, detail } => {
                if let Some(user) = User::find(user_id).await? {
                    access_log::write(&user, kind, detail.as_deref(), visit).await?;
                }
            }
        }
    }

    Ok(new_token)
}

fn way_in(path: &str) -> &'static str {
    match path {
        "/register" => "Création du premier compte",
        "/two-factor-challenge" => "Code",
        path if path.starts_with("/auth/github/") => "GitHub",
        path if path.starts_with("/auth/google/") => "Google",
        _ => "Mot de passe",
    }
}
