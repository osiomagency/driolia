use laravel::config::session::Session;
use laravel::config::{self, Env};
use laravel::time::ToSpan;

use crate::services::session_rules::MAX_DAYS;

/// What decides how long a session lasts is in `session_rules`: this lifetime is only the furthest it goes.
#[config::section]
fn session(env: &Env) -> Session {
    let session = Session::from_env(env);
    let url = env.get::<String>("APP_URL").unwrap_or_default();
    let is_secure = url.starts_with("https://") && session.secure != Some(false);
    // A cookie with this prefix cannot be set by another subdomain. Browsers want it exactly like this.
    let has_prefix =
        is_secure && session.domain.is_none() && session.path == "/" && env.get::<String>("SESSION_COOKIE").is_none();

    Session {
        lifetime: MAX_DAYS.days().into(),
        expire_on_close: true,
        http_only: true,
        cookie: if has_prefix {
            format!("__Host-{}", session.cookie)
        } else {
            session.cookie.clone()
        },
        ..session
    }
}
