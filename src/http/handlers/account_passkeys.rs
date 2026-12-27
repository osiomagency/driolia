//! The passkeys of the account that is signed in.

use laravel::auth::Authenticated;
use laravel::model::update;
use laravel::prelude::*;
use laravel::validation::{InvalidInput, ValidRequest};
use serde_json::{Value, json};

use crate::http::handlers::{account_sign_ins, servers};
use crate::models::{AccessEventKind, AccessRules, Passkey, SignInLevel, User};
use crate::services::identity::{self, Means, Method, Proof};
use crate::services::passkeys::{self, MAX_PER_ACCOUNT, Refusal, Site};
use crate::services::{access_log, recovery_codes};

#[laravel::input]
#[validate(authenticated)]
pub struct NewPasskey {
    #[validate(
        required.message("Donne un nom à cette clé."),
        max_length(60).message("Le nom ne peut pas dépasser 60 caractères."),
    )]
    name: String,
    /// What the browser made. Its shape is checked with its signature.
    credential: Value,
}

#[laravel::input]
#[validate(authenticated, form = "passkey")]
pub struct PasskeyName {
    #[validate(
        required.message("Donne un nom à cette clé."),
        max_length(60).message("Le nom ne peut pas dépasser 60 caractères."),
    )]
    name: String,
}

pub async fn store(
    Authenticated(user): Authenticated<User>,
    session: Session,
    input: ValidRequest<NewPasskey>,
) -> laravel::Result<Response> {
    let (form, request) = input.into_parts();
    let site = Site::current().map_err(|_| laravel::abort(404))?;
    let Ok(answer) = serde_json::from_value(form.credential) else {
        return Ok(refuse("Ton navigateur a donné une réponse illisible. Réessaie."));
    };

    let made = passkeys::changing(&user, async || {
        if Passkey::of(&user).await?.len() >= MAX_PER_ACCOUNT {
            return Ok(None);
        }

        passkeys::register(&session, &site, &user, &form.name, &answer)
            .await
            .map(Some)
    })
    .await?;

    let passkey = match made {
        None => return Ok(refuse("Ton compte a déjà 20 clés d'accès. Retires-en une d'abord.")),
        Some(Err(Refusal::Expired)) => return Ok(refuse("La demande a expiré. Réessaie.")),
        Some(Err(Refusal::NotVerified)) => {
            return Ok(refuse(
                "Cet appareil n'a pas vérifié que c'est toi : il faut une empreinte, un visage ou un code PIN.",
            ));
        }
        Some(Err(_)) => return Ok(refuse("Cette clé d'accès n'a pas été acceptée. Réessaie.")),
        Some(Ok(passkey)) => passkey,
    };

    let had_to_comply = identity::access(&session, &user).await? != identity::Access::Open;

    identity::enrolled(&session, &user, Method::Passkey(&passkey));
    access_log::record(&user, AccessEventKind::PasskeyAdded, Some(&passkey.name), &request).await?;
    session.flash("status", format!("Clé d'accès « {} » ajoutée.", passkey.name));

    let url = if had_to_comply {
        route!(servers::index)?
    } else {
        route!(account_sign_ins::index)?
    };

    Ok(Json(json!({ "redirect": url })).into_response())
}

pub async fn update(
    Authenticated(user): Authenticated<User>,
    Params(id): Params<i64>,
    Valid(form): Valid<PasskeyName>,
) -> laravel::Result<Redirect> {
    let mut passkey = find(&user, id).await?;

    update!(passkey { name: form.name }).await?;

    Ok(redirect!(account_sign_ins::index).with("status", "Nom enregistré."))
}

/// Take a passkey away, and close the sessions it opened. Refused when the account would be locked out,
/// or would no longer meet the rules of the panel.
pub async fn destroy(
    Authenticated(user): Authenticated<User>,
    Params(id): Params<i64>,
    session: Session,
    request: Request,
) -> laravel::Result<Redirect> {
    let passkey = find(&user, id).await?;
    let name = passkey.name.clone();

    let refusal = passkeys::changing(&user, async || {
        let mut user = User::find_or_fail(user.id).await?;
        let refusal = refusal_to_remove(&user, &passkey).await?;

        if refusal.is_none() {
            passkey.delete().await?;

            // They only replace a passkey.
            if user.recovery_codes.is_some() && Passkey::of(&user).await?.is_empty() {
                recovery_codes::keep(&mut user, None).await?;
            }
        }

        Ok(refusal)
    })
    .await?;

    if let Some(refusal) = refusal {
        let mut errors = InvalidInput::new();
        errors.add("passkeys", refusal);

        return Ok(redirect!(account_sign_ins::index).with_errors(errors));
    }

    if Proof::of(&session, &user).passkey_id == Some(id) {
        identity::forget_passkey(&session, &user);
    }

    access_log::record(&user, AccessEventKind::PasskeyRemoved, Some(&name), &request).await?;

    Ok(redirect!(account_sign_ins::index).with(
        "status",
        format!(
            "Clé d'accès « {name} » retirée. Supprime-la aussi de ton appareil ou de ton gestionnaire de mots de passe."
        ),
    ))
}

async fn find(user: &User, id: i64) -> laravel::Result<Passkey> {
    Passkey::first_where(Passkey::id.eq(id) & Passkey::belongs_to(user))
        .await?
        .or_abort(404)
}

async fn refusal_to_remove(user: &User, passkey: &Passkey) -> laravel::Result<Option<&'static str>> {
    // One made for another address opens nothing already.
    if Site::current().is_ok_and(|site| site.rp_id != passkey.rp_id) {
        return Ok(None);
    }

    let left = Means::of(user).await?.without_a_passkey();

    refusal_to_keep_only(user, &left).await
}

/// Why an account cannot be left with only these means.
pub(super) async fn refusal_to_keep_only(user: &User, left: &Means) -> laravel::Result<Option<&'static str>> {
    if user.only_passkeys && !left.can_do_without_password() {
        return Ok(Some(
            "Ton compte n'accepte que les clés d'accès : il lui en faut deux, ou une avec des codes de secours. Ajoute d'abord une autre clé, ou accepte de nouveau le mot de passe.",
        ));
    }

    let level = AccessRules::sign_in_level().await?;

    if left.reach(level) {
        return Ok(None);
    }

    Ok(Some(if level == SignInLevel::Passkey {
        "Le panel demande une clé d'accès à tout le monde : ajoute d'abord une autre clé."
    } else {
        "Le panel demande deux étapes à tout le monde : garde une clé d'accès ou l'application de codes."
    }))
}

fn refuse(message: &str) -> Response {
    (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "message": message }))).into_response()
}
