use laravel::config::session::Driver;
use laravel::cookie::Cookie;
use laravel::http::{Next, StatusCode, header, middleware};
use laravel::prelude::*;

use crate::http::middleware::agent::allows;
use crate::services::{devices, session_rules, sign_in_events};
use crate::support::visit::Visit;

/// The framework signs a browser back in with this cookie for 400 days, whatever the rules say. The panel does not
/// use it: the row of the session is the only thing that lets somebody in, and deleting it is enough.
const REMEMBER_COOKIE: &str = "remember_web";
/// For scripts that read the CSRF token from a cookie. Those of the panel read it in the page.
const XSRF_COOKIE: &str = "XSRF-TOKEN";

/// New visitors one origin may bring in a minute. Each gets a session, which is a row in the database.
const MAX_NEW_VISITORS_PER_MINUTE: i64 = 120;

/// Outside of the other middleware of the pages: sees the cookies exactly as the browser sends and gets them.
#[middleware]
pub async fn filter_cookies(mut request: Request, next: Next) -> laravel::Result<Response> {
    let config = laravel::config();
    let had_remember_cookie = remove_cookie(&mut request, REMEMBER_COOKIE);
    let is_partial = request.header("hx-request").is_some();
    let mut response = next.run(request).await;

    // A panel that refreshes itself would show the sign-in page inside the page once the session is over.
    if is_partial && response.status().is_redirection() && leads_to_sign_in(&response) {
        response = response
            .with_status(StatusCode::UNAUTHORIZED)
            .with_header("hx-refresh", "true");
    }

    let keeps_session = response
        .extensions()
        .get::<Session>()
        .is_some_and(session_rules::is_remembered);
    let session_cookie = format!("{}=", config.session.cookie);
    let cookies: Vec<_> = response.headers().get_all(header::SET_COOKIE).iter().cloned().collect();
    response.headers_mut().remove(header::SET_COOKIE);

    for cookie in cookies {
        let Ok(text) = cookie.to_str() else { continue };

        if [REMEMBER_COOKIE, XSRF_COOKIE]
            .iter()
            .any(|name| text.strip_prefix(name).is_some_and(|rest| rest.starts_with('=')))
        {
            continue;
        }

        // Without a duration, the browser forgets it when it closes.
        let cookie = if keeps_session && text.starts_with(&session_cookie) {
            format!("{text}; Max-Age={}", config.session.lifetime.as_secs()).try_into()?
        } else {
            cookie
        };
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }

    if had_remember_cookie {
        response.headers_mut().append(
            header::SET_COOKIE,
            format!("{REMEMBER_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax").try_into()?,
        );
    }

    Ok(response)
}

/// Between the decryption of the cookies and the session: whoever comes without one is about to get a new one.
#[middleware]
pub async fn limit_new_visitors(request: Request, next: Next) -> laravel::Result<Response> {
    let sessions = &laravel::config().session;
    let adds_a_row = sessions.driver == Driver::Database && request.cookie(&sessions.cookie).is_none();

    if adds_a_row
        && !allows(
            &format!("visitors:{}", request.ip_network()),
            MAX_NEW_VISITORS_PER_MINUTE,
        )
        .await?
    {
        return Ok((StatusCode::TOO_MANY_REQUESTS, "Trop de requêtes.\n").into_response());
    }

    Ok(next.run(request).await)
}

/// Inside the session: closes it when it is over, and writes who signed in, or was refused, during the request.
#[middleware]
pub async fn follow_session(mut request: Request, next: Next) -> laravel::Result<Response> {
    let Some(session) = request.extension::<Session>().cloned() else {
        return Ok(next.run(request).await);
    };

    let visit = Visit::of(&request);
    let path = request.path().to_owned();
    let device_token = request.cookie(devices::COOKIE);
    request.extensions_mut().insert(visit.clone());

    session_rules::enforce(&session).await?;

    let id = session.id();
    let was_signed_in = session_rules::is_signed_in(&session);
    let response = next.run(request).await;

    if was_signed_in && session_rules::is_signed_in(&session) && session.id() != id {
        devices::session_moved(&id, &session.id()).await?;
    }

    match sign_in_events::write(&session, &path, device_token, &visit).await {
        Ok(Some(token)) => Ok(response.with_cookie(Cookie::new(devices::COOKIE, token).forever())),
        Ok(None) => Ok(response),
        // A log that cannot be written must not keep the owner out.
        Err(error) => {
            laravel::report(error);

            Ok(response)
        }
    }
}

fn leads_to_sign_in(response: &Response) -> bool {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|location| location.to_str().ok())
        .and_then(|location| location.split('?').next())
        .is_some_and(|location| location.ends_with("/login"))
}

/// Returns whether it was there.
fn remove_cookie(request: &mut Request, name: &str) -> bool {
    let cookies: Vec<String> = request
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|cookies| cookies.to_str().ok())
        .flat_map(|cookies| cookies.split(';'))
        .map(|cookie| cookie.trim().to_owned())
        .collect();
    let kept: Vec<_> = cookies
        .iter()
        .filter(|cookie| cookie.split('=').next() != Some(name))
        .map(String::as_str)
        .collect();

    if kept.len() == cookies.len() {
        return false;
    }

    let kept = kept.join("; ");
    request.headers_mut().remove(header::COOKIE);

    if let Ok(value) = kept.parse() {
        request.headers_mut().insert(header::COOKIE, value);
    }

    true
}
