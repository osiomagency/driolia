//! Signing in with a passkey. It counts as two steps: the device, and the fingerprint, the face or
//! the PIN of its owner. No code is asked.

use laravel::auth::Auth;
use laravel::http::header;
use laravel::prelude::*;
use serde_json::json;

use crate::http::handlers::servers;
use crate::models::{AccessEventKind, User};
use crate::services::identity::{self, Method};
use crate::services::passkeys::{self, Refused, Site};
use crate::services::{access_log, panel_access};

/// The same whatever went wrong: it must not tell which accounts and which passkeys exist.
const REFUSED: &str = "Cette clé d'accès n'a pas été acceptée. Réessaie, ou connecte-toi autrement.";

pub async fn store(auth: Auth<User>, session: Session, request: Request) -> laravel::Result<Response> {
    let site = Site::current().map_err(|_| laravel::abort(404))?;
    let Ok(answer) = serde_json::from_value(request.json()?) else {
        return refuse(None, "Réponse illisible", &request).await;
    };

    let (user, passkey) = match passkeys::sign_in(&session, &site, &answer).await? {
        Ok(found) => found,
        Err(Refused { reason, user }) => return refuse(user.as_ref(), &reason.to_string(), &request).await,
    };

    if !panel_access::still_allows(&user) {
        return refuse(Some(&user), "Compte qui n'est plus autorisé", &request).await;
    }

    let method = Method::Passkey(&passkey);

    auth.login(&user).await?;
    identity::signed_in(&session, &user, method).await?;
    access_log::record(&user, AccessEventKind::SignedIn, Some(&method.label()), &request).await?;

    let page = Redirect::intended(servers::index, ()).into_response();
    let url = page.headers().get(header::LOCATION).and_then(|url| url.to_str().ok());

    Ok(Json(json!({ "redirect": url })).into_response())
}

async fn refuse(user: Option<&User>, reason: &str, request: &Request) -> laravel::Result<Response> {
    access_log::record_refusal(user.map(|user| user.email.as_str()), reason, request).await?;

    Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "message": REFUSED }))).into_response())
}
