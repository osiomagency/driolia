//! Proving again who you are, before something sensitive or because the panel asks for more than a password.

use laravel::auth::{Auth, Authenticated, TwoFactor};
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::validation::{ValidRequest, invalid};

use crate::http::handlers::servers;
use crate::http::middleware::resume;
use crate::models::{AccessEventKind, SignInLevel, User};
use crate::services::identity::{self, Access, CodeKind, Means, Method, Proof, Questions};
use crate::services::passkeys::Site;
use crate::services::{access_log, recovery_codes};

#[laravel::input]
#[validate(authenticated)]
pub struct Answers {
    password: Option<Password>,
    code: Option<Password>,
}

pub async fn create(Authenticated(user): Authenticated<User>, session: Session) -> laravel::Result<Response> {
    let access = identity::access(&session, &user).await?;

    if access == Access::Open && Proof::of(&session, &user).is_recent() {
        return Ok(redirect!(servers::index).into_response());
    }

    let required = identity::required_level(&user).await?;
    let means = Means::of(&user).await?;

    Ok(view(
        "auth.confirm",
        data! {
            has_passkeys => means.passkey_count > 0,
            questions => Questions::for_account(&means, required),
            is_required_to_enter => access != Access::Open,
            asks_for_passkey => required == SignInLevel::Passkey,
            origin => Site::current().ok().map(|site| site.origin()),
            provider => user.provider.as_deref().map(provider_label),
        },
    )
    .into_response())
}

pub async fn store(
    Authenticated(user): Authenticated<User>,
    auth: Auth<User>,
    two_factor: TwoFactor<User>,
    session: Session,
    input: ValidRequest<Answers>,
) -> laravel::Result<Redirect> {
    let (answers, request) = input.into_parts();
    let required = identity::required_level(&user).await?;
    let Some(questions) = Questions::for_account(&Means::of(&user).await?, required) else {
        invalid!(password => "Utilise ta clé d'accès.");
    };

    if let Err(limit) = rate_limit::attempt(&limit_key(&user), Limit::per_minute(5)).await? {
        let seconds = limit.retry_after().as_secs().max(1);

        invalid!(password => format!("Trop d'essais. Réessaie dans {seconds} s."));
    }

    let Some(method) = check(&auth, &two_factor, &user, questions, &answers).await? else {
        access_log::record_refusal(Some(&user.email), "Confirmation refusée", &request).await?;

        match (questions.asks_password, questions.code) {
            (true, None) => invalid!(password => "Mot de passe incorrect."),
            (true, Some(_)) => invalid!(password => "Mot de passe ou code incorrect."),
            (false, _) => invalid!(code => "Code incorrect."),
        }
    };

    rate_limit::clear(&limit_key(&user)).await?;
    identity::confirmed(&session, &user, method);
    access_log::record(&user, AccessEventKind::Confirmed, Some(&method.label()), &request).await?;

    Ok(Redirect::to(resume(&session)))
}

/// How they proved who they are, or None when something is missing or wrong.
async fn check(
    auth: &Auth<User>,
    two_factor: &TwoFactor<User>,
    user: &User,
    questions: Questions,
    answers: &Answers,
) -> laravel::Result<Option<Method<'static>>> {
    if questions.asks_password {
        match &answers.password {
            Some(password) if auth.check_password(password).await? => {}
            _ => return Ok(None),
        }
    }

    let (Some(kind), code) = (questions.code, &answers.code) else {
        return Ok(Some(Method::Password));
    };
    let Some(code) = code else {
        return Ok(None);
    };

    if recovery_codes::looks_like_one(code) {
        return Ok(recovery_codes::redeem(two_factor, user, code)
            .await?
            .then_some(Method::RecoveryCode));
    }

    if kind == CodeKind::Recovery {
        return Ok(None);
    }

    match two_factor.verify(user, code).await {
        Ok(_) => Ok(Some(Method::Code)),
        Err(error) if error.status().is_client_error() => Ok(None),
        Err(error) => Err(error),
    }
}

fn limit_key(user: &User) -> String {
    format!("confirm-identity:{}", user.id)
}

fn provider_label(provider: &str) -> &str {
    match provider {
        "github" => "GitHub",
        "google" => "Google",
        other => other,
    }
}
