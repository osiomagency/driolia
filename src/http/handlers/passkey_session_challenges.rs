use laravel::prelude::*;
use serde_json::Value;

use crate::services::passkeys::{self, Site};

/// What the browser has to sign to open the panel. It names no account: it is the same for everybody.
pub async fn store(session: Session) -> laravel::Result<Json<Value>> {
    let site = Site::current().map_err(|_| laravel::abort(404))?;

    passkeys::ask_to_sign_in(&session, &site).map(Json)
}
