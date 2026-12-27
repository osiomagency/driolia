//! Who the person behind a session is, beyond their password: what the panel asks everybody for, and
//! a new proof before what is sensitive.

use laravel::auth::Auth;
use laravel::http::{Method, Next, middleware};
use laravel::prelude::*;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};
use url::Url;

use crate::http::handlers::{confirmations, sessions, sign_in_requirements};
use crate::http::middleware::route_name;
use crate::models::{SignInLevel, User};
use crate::services::identity::{self, Access, Confirmation, Proof};

/// What asks for a proof of less than `identity::CONFIRMED_MINUTES`, by handler, the way ROUTES names them.
/// A page is in the list when the forms it holds are: they are then never interrupted.
pub const CONFIRMED_ROUTES: [&str; 45] = [
    "account_sign_ins::index",
    "account_sign_ins::update",
    "account_passkey_challenges::store",
    "account_passkeys::store",
    "account_passkeys::update",
    "account_passkeys::destroy",
    "account_passwords::update",
    "two_factor::store",
    "two_factor::update",
    "two_factor::destroy",
    "two_factor_recovery_codes::store",
    "sign_in_requirements::show",
    "api_tokens::store",
    "users::store",
    "users::update",
    "users::destroy",
    "user_links::store",
    "roles::store",
    "roles::update",
    "roles::destroy",
    "access_rules::update",
    "mail_settings::edit",
    "mail_settings::update",
    "mail_settings::destroy",
    "servers::update",
    "servers::destroy",
    "server_connections::update",
    "server_host_keys::destroy",
    "server_agents::store",
    "server_terminals::show",
    "server_firewalls::update",
    "server_firewall_rules::store",
    "server_firewall_rules::destroy",
    "server_ssh_accesses::update",
    "server_ssh_keys::store",
    "server_ssh_keys::destroy",
    "server_ssh_bans::store",
    "server_ssh_bans::destroy",
    "user_devices::destroy",
    "server_fail2ban::store",
    "server_commands::store",
    "scheduled_commands::store",
    "scheduled_commands::update",
    "custom_metrics::store",
    "custom_metrics::update",
];

/// What stays open to an account that does not sign in with what the panel asks for: the way to comply, and the way out.
pub const COMPLIANCE_ROUTES: [&str; 10] = [
    "sign_in_requirements::show",
    "confirmations::create",
    "confirmations::store",
    "confirmation_challenges::store",
    "passkey_confirmations::store",
    "account_passkey_challenges::store",
    "account_passkeys::store",
    "two_factor::store",
    "two_factor::update",
    "sessions::destroy",
];

/// Of those, the ones that give the account a passkey.
const ENROLLMENT_ROUTES: [&str; 3] = [
    "sign_in_requirements::show",
    "account_passkey_challenges::store",
    "account_passkeys::store",
];

/// And those that give it an application, which is not enough when the rules ask for a passkey.
const APPLICATION_ROUTES: [&str; 2] = ["two_factor::store", "two_factor::update"];

/// Where to go back to once they proved who they are, and what they had typed.
const RETURN_URL: &str = "identity.return_url";
const RETURN_INPUT: &str = "identity.return_input";

/// Never kept, not even in the session.
const SECRET_NAMES: [&str; 8] = [
    "password",
    "passphrase",
    "secret",
    "token",
    "key",
    "code",
    "credential",
    "_method",
];

/// More than any form of the panel holds.
const MAX_KEPT_INPUT_BYTES: usize = 16_000;

/// Only leaves the way to comply to an account that signs in with less than the rules ask for.
#[middleware]
pub async fn ensure_sign_in_level(
    auth: Auth<User>,
    session: Session,
    request: Request,
    next: Next,
) -> laravel::Result<Response> {
    let Some(user) = auth.user().await? else {
        return Ok(next.run(request).await);
    };

    if identity::lost_its_passkey(&session, &user).await? {
        auth.logout_current_device().await?;

        let mut errors = InvalidInput::new();
        errors.add(
            "sso",
            "La clé d'accès de cette session a été retirée du compte. Connecte-toi à nouveau.",
        );

        return Ok(redirect!(sessions::create).with_errors(errors).into_response());
    }

    let route = request.current_route().or_abort(404)?;
    let route = route_name(route.handler());
    let access = identity::access(&session, &user).await?;
    // An account that has a passkey must show it before it adds another one.
    let is_open = match access {
        Access::Open => true,
        Access::MustConfirm => {
            COMPLIANCE_ROUTES.contains(&route)
                && !ENROLLMENT_ROUTES.contains(&route)
                && !APPLICATION_ROUTES.contains(&route)
        }
        Access::MustEnroll(level) => {
            COMPLIANCE_ROUTES.contains(&route) && (level < SignInLevel::Passkey || !APPLICATION_ROUTES.contains(&route))
        }
    };

    if is_open {
        return Ok(next.run(request).await);
    }

    let (url, message) = if access == Access::MustConfirm {
        (
            route!(confirmations::create)?,
            "Le panel attend encore ta clé d'accès ou ton code.",
        )
    } else {
        (
            route!(sign_in_requirements::show)?,
            "Protège d'abord ton compte : le panel le demande à tout le monde.",
        )
    };

    turn_away(&session, request, StatusCode::FORBIDDEN, url, message).await
}

/// Asks for a new proof before what is sensitive: a browser left open must not be enough.
#[middleware]
pub async fn confirm_identity(
    auth: Auth<User>,
    session: Session,
    confirmation: Inject<Confirmation>,
    request: Request,
    next: Next,
) -> laravel::Result<Response> {
    let route = request.current_route().or_abort(404)?;
    let is_sensitive = CONFIRMED_ROUTES.contains(&route_name(route.handler()));

    if !is_sensitive || *confirmation == Confirmation::Given {
        return Ok(next.run(request).await);
    }

    let user = auth.user().await?.or_abort(401)?;

    if Proof::of(&session, &user).is_recent() {
        return Ok(next.run(request).await);
    }

    turn_away(
        &session,
        request,
        StatusCode::LOCKED,
        route!(confirmations::create)?,
        "Confirme d'abord que c'est bien toi.",
    )
    .await
}

/// Send the person to a page that says what is missing, in the way the request can follow. Nothing ran.
async fn turn_away(
    session: &Session,
    mut request: Request,
    status: StatusCode,
    url: String,
    message: &str,
) -> laravel::Result<Response> {
    let is_upgrade = request
        .header("upgrade")
        .is_some_and(|protocol| protocol.eq_ignore_ascii_case("websocket"));

    // Nobody reads the answer: the page asks again without the upgrade to know why.
    if is_upgrade {
        return Ok((status, message.to_owned()).into_response());
    }

    let is_htmx = request.header("hx-request").is_some();
    let is_page = request.method() == Method::GET && !is_htmx && !request.expects_json();

    if is_page {
        session.put(RETURN_URL, path_of(&request.full_url()));
        session.forget(RETURN_INPUT);

        return Ok(Redirect::to(url).into_response());
    }

    session.put(RETURN_URL, page_of(session, &request));
    session.forget(RETURN_INPUT);

    if is_htmx {
        return Ok((status, [("hx-redirect", url)], message.to_owned()).into_response());
    }

    if request.expects_json() {
        return Ok((status, Json(json!({ "message": message, "confirm_url": url }))).into_response());
    }

    request.load_input().await?;
    keep_input(session, &request);

    Ok(Redirect::to(url).into_response())
}

/// Where to go back to now that they proved who they are. What they had typed waits for them there.
pub fn resume(session: &Session) -> String {
    if let Some(input) = session.pull::<Map<String, Value>>(RETURN_INPUT) {
        session.flash("_old_input", input);
        session.flash(
            "status",
            "C'est bien toi. Rien n'a encore été fait : relance ton action.",
        );
    }

    session.pull(RETURN_URL).unwrap_or_else(|| "/".to_owned())
}

/// The page that holds the form or the button that was used.
fn page_of(session: &Session, request: &Request) -> String {
    let origin = request.origin();

    request
        .header("hx-current-url")
        .or_else(|| request.header("referer"))
        .filter(|page| Url::parse(page).is_ok_and(|page| page.origin().ascii_serialization() == origin))
        .map(str::to_owned)
        .or_else(|| session.previous_url())
        .map_or_else(|| "/".to_owned(), |page| path_of(&page))
}

/// Only the path and the query: whatever the browser sent, it leads to this panel.
fn path_of(url: &str) -> String {
    let Ok(url) = Url::parse(url) else {
        return "/".to_owned();
    };
    let path = url.path().trim_start_matches(['/', '\\']);

    match url.query() {
        Some(query) => format!("/{path}?{query}"),
        None => format!("/{path}"),
    }
}

fn keep_input(session: &Session, request: &Request) {
    let Ok(mut input) = request.parse::<Map<String, Value>>() else {
        return;
    };

    input.retain(|name, _| {
        let name = name.to_lowercase();

        name.starts_with("public_") || !SECRET_NAMES.iter().any(|secret| name.contains(secret))
    });

    let is_short = serde_json::to_string(&input).is_ok_and(|text| text.len() <= MAX_KEPT_INPUT_BYTES);

    session.put(RETURN_INPUT, if is_short { input } else { Map::new() });
}

#[cfg(test)]
mod tests {
    use super::path_of;

    #[test]
    fn the_way_back_never_leaves_the_panel() {
        assert_eq!(path_of("https://panel.test/servers/3?tab=ssh"), "/servers/3?tab=ssh");
        assert_eq!(path_of("https://panel.test//evil.test/x"), "/evil.test/x");
        assert_eq!(path_of("https://panel.test/\\evil.test"), "/evil.test");
        assert_eq!(path_of("javascript:alert(1)"), "/alert(1)");
        assert_eq!(path_of("pas une adresse"), "/");
    }
}
