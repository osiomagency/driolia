use laravel::auth::Authenticated;
use laravel::prelude::*;
use serde_json::json;

use crate::http::middleware::resume;
use crate::models::{AccessEventKind, User};
use crate::services::access_log;
use crate::services::identity::{self, Method};
use crate::services::passkeys::{self, Site};

pub async fn store(
    Authenticated(user): Authenticated<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let site = Site::current().map_err(|_| laravel::abort(404))?;
    let Ok(answer) = serde_json::from_value(request.json()?) else {
        return refuse(&user, "Réponse illisible", &request).await;
    };

    let passkey = match passkeys::confirm(&session, &site, &user, &answer).await? {
        Ok(passkey) => passkey,
        Err(reason) => return refuse(&user, &reason.to_string(), &request).await,
    };
    let method = Method::Passkey(&passkey);

    identity::confirmed(&session, &user, method);
    access_log::record(&user, AccessEventKind::Confirmed, Some(&method.label()), &request).await?;

    Ok(Json(json!({ "redirect": resume(&session) })).into_response())
}

async fn refuse(user: &User, reason: &str, request: &Request) -> laravel::Result<Response> {
    access_log::record_refusal(Some(&user.email), reason, request).await?;

    Ok((
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({ "message": "Cette clé d'accès n'a pas été acceptée. Réessaie." })),
    )
        .into_response())
}
