use laravel::auth::Auth;
use laravel::http::{Next, middleware};
use laravel::prelude::*;
use laravel::validation::InvalidInput;

use crate::http::handlers::sessions;
use crate::models::User;
use crate::services::panel_access;

/// Until somebody owns the panel, its first account can be created from the page only on the machine itself.
/// Anywhere else, the first stranger to find it would get the keys of every server.
#[middleware]
pub async fn ensure_may_claim(request: Request, next: Next) -> laravel::Result<Response> {
    if !panel_access::is_local(&request) && !panel_access::is_claimed().await? {
        return Ok(view("auth.unclaimed", data! {})
            .into_response()
            .with_status(StatusCode::FORBIDDEN));
    }

    Ok(next.run(request).await)
}

/// Closes the API to the tokens of accounts that are no longer allowed to use the panel.
#[middleware]
pub async fn ensure_token_access(auth: Auth<User>, request: Request, next: Next) -> laravel::Result<Response> {
    if !auth.user().await?.is_some_and(|user| panel_access::still_allows(&user)) {
        laravel::abort!(403, "Ce compte n'est plus autorisé à utiliser le panel.");
    }

    Ok(next.run(request).await)
}

/// Sign out accounts that are no longer allowed to use the panel.
#[middleware]
pub async fn ensure_panel_access(auth: Auth<User>, request: Request, next: Next) -> laravel::Result<Response> {
    if let Some(user) = auth.user().await?
        && !panel_access::still_allows(&user)
    {
        auth.logout_current_device().await?;

        let mut errors = InvalidInput::new();
        errors.add("sso", "Ce compte n'est plus autorisé à utiliser le panel.");

        return Ok(redirect!(sessions::create).with_errors(errors).into_response());
    }

    Ok(next.run(request).await)
}
