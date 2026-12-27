use laravel::auth::Authenticated;
use laravel::prelude::*;
use serde_json::Value;

use crate::models::User;
use crate::services::passkeys::{self, Site};

/// What one of the passkeys of the account has to sign.
pub async fn store(Authenticated(user): Authenticated<User>, session: Session) -> laravel::Result<Json<Value>> {
    let site = Site::current().map_err(|_| laravel::abort(404))?;

    passkeys::ask_to_confirm(&session, &site, &user).await.map(Json)
}
