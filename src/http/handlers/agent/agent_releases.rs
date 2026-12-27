use laravel::prelude::*;

use super::{caller, plain_text};
use crate::services::agent::update;

/// Give the agent the signed version it was asked to install, once.
pub async fn store(request: Request) -> laravel::Result<Response> {
    let agent = caller(&request)?;
    let release = update::take(&agent).await?.or_abort(404)?;

    Ok(plain_text(release).with_header("cache-control", "no-store"))
}
