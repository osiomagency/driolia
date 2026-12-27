use laravel::auth::Auth;
use laravel::auth::social::{self, Provider};
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::validation::InvalidInput;

use crate::http::handlers::{servers, sessions};
use crate::models::{Role, User};
use crate::services::identity::{self, Method};
use crate::services::{access_log, panel_access};

const PROVIDERS: [(&str, &str); 2] = [("github", "GitHub"), ("google", "Google")];

/// The name and label of the providers whose keys are configured.
pub(super) fn offered() -> Vec<(&'static str, &'static str)> {
    let config = laravel::config();

    PROVIDERS
        .into_iter()
        .filter(|(name, _)| config.social.client(name).is_some())
        .collect()
}

/// Send the visitor to the provider.
pub async fn redirect(Params(provider): Params<Provider>) -> laravel::Result<Redirect> {
    label(&provider)?;

    social::redirect(provider)
}

/// Sign in the account the provider vouches for, when the panel allows it.
pub async fn callback(
    auth: Auth<User>,
    session: Session,
    Params(provider): Params<Provider>,
    request: Request,
) -> laravel::Result<Redirect> {
    let label = label(&provider)?;

    let profile = match social::user(provider).await {
        Ok(profile) => profile,
        Err(error) => {
            laravel::report(error);

            return Ok(refuse(format!("La connexion avec {label} a échoué. Réessaie.")));
        }
    };

    let Some(email) = profile
        .verified_email()
        .map(panel_access::normalize)
        .filter(|email| !email.is_empty())
    else {
        return Ok(refuse(format!(
            "{label} n'a fourni aucune adresse e-mail vérifiée pour ce compte."
        )));
    };

    let user = panel_access::one_at_a_time(async || {
        if !panel_access::allows(&email).await? || !panel_access::may_claim(&request).await? {
            return Ok(None);
        }

        save_user(&email, &profile).await.map(Some)
    })
    .await?;

    let Some(user) = user else {
        access_log::record_refusal(Some(&email), &format!("Compte {label} non autorisé"), &request).await?;

        return Ok(refuse(format!(
            "Le compte {email} n'est pas autorisé à utiliser ce panel."
        )));
    };

    auth.login(&user).remember(true).with_two_factor().await?;
    identity::signed_in(&session, &user, Method::Provider).await?;

    Ok(Redirect::intended(servers::index, ()))
}

async fn save_user(email: &str, profile: &social::User) -> laravel::Result<User> {
    let name = [&profile.name, &profile.nickname]
        .into_iter()
        .flatten()
        .find(|name| !name.is_empty())
        .map_or(email, String::as_str);

    if let Some(mut user) = User::first_where(User::email.eq(email)).await? {
        update!(user {
            name,
            provider: profile.provider.as_str(),
            provider_id: &profile.id,
            avatar: profile.avatar.as_deref(),
        })
        .await?;

        return Ok(user);
    }

    // The first account owns the panel. The next ones, let in by the allow-list, only look until told otherwise.
    let role_id = if panel_access::is_claimed().await? {
        Role::VIEWER
    } else {
        Role::ADMIN
    };

    create!(User {
        name,
        email,
        role_id,
        provider: profile.provider.as_str(),
        provider_id: &profile.id,
        avatar: profile.avatar.as_deref(),
    })
    .await
}

/// The label of a provider the login page offers. Any other is not found.
fn label(provider: &Provider) -> laravel::Result<&'static str> {
    offered()
        .into_iter()
        .find(|(name, _)| provider == name)
        .map(|(_, label)| label)
        .ok_or_else(|| laravel::abort(404))
}

fn refuse(reason: String) -> Redirect {
    let mut errors = InvalidInput::new();
    errors.add("sso", reason);

    redirect!(sessions::create).with_errors(errors)
}
