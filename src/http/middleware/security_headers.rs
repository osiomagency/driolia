use laravel::config::app::Environment;
use laravel::http::{HeaderValue, Next, header, middleware};
use laravel::prelude::*;
use laravel::view;

/// Browsers of this panel only come back over HTTPS for a year.
const STRICT_TRANSPORT: &str = "max-age=31536000";

/// What a page may never use, and what only the panel itself may.
const PERMISSIONS: &str = "accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), \
    gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=(), clipboard-read=(self), \
    clipboard-write=(self), publickey-credentials-create=(self), publickey-credentials-get=(self)";

/// Tells the browser what the pages of the panel may do, so that a text that would slip into one as HTML runs nothing
/// and sends nothing.
#[middleware]
pub async fn add_security_headers(request: Request, next: Next) -> laravel::Result<Response> {
    let nonce = laravel::str::random(32);
    view::use_csp_nonce(&nonce);

    let policy = content_security_policy(&nonce, &request.origin());
    let is_secure = request.is_secure();
    let is_api = request.path().starts_with("/api/");
    let mut response = next.run(request).await;
    let is_private = is_api || response.extensions().get::<Session>().is_some();
    let headers = response.headers_mut();

    headers.insert(header::CONTENT_SECURITY_POLICY, policy.try_into()?);
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    headers.insert("permissions-policy", HeaderValue::from_static(PERMISSIONS));
    headers.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
    headers.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));

    let is_never_stored = headers
        .get(header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("no-store"));

    if is_private && !is_never_stored {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }

    if is_secure {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(STRICT_TRANSPORT),
        );
        secure_cookies(headers)?;
    }

    Ok(response)
}

/// The scripts are those of the panel and the few inline ones that carry the nonce. The styles may be inline: the
/// widths of the bars are, and so is what the terminal, the API documentation and Vite write.
fn content_security_policy(nonce: &str, origin: &str) -> String {
    let (vite, vite_socket) = vite_server().unwrap_or_default();
    // Old Safari does not count the WebSockets of the panel as its own origin.
    let socket = if origin
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b":/.-[]".contains(&byte))
    {
        origin.replacen("http", "ws", 1)
    } else {
        String::new()
    };

    [
        "default-src 'none'".to_owned(),
        format!("script-src 'self' 'nonce-{nonce}' {vite}"),
        format!("style-src 'self' 'unsafe-inline' https://fonts.bunny.net {vite}"),
        format!("font-src 'self' data: https://fonts.bunny.net {vite}"),
        // The pictures of the accounts that sign in with GitHub or Google.
        format!("img-src 'self' data: https://avatars.githubusercontent.com https://*.googleusercontent.com {vite}"),
        format!("connect-src 'self' {socket} {vite} {vite_socket}"),
        "manifest-src 'self'".to_owned(),
        "form-action 'self'".to_owned(),
        "base-uri 'none'".to_owned(),
        "frame-ancestors 'none'".to_owned(),
    ]
    .map(|directive| directive.split_whitespace().collect::<Vec<_>>().join(" "))
    .join("; ")
}

/// Where `npm run dev` serves the scripts and the styles from, only while the panel is developed.
fn vite_server() -> Option<(String, String)> {
    let config = laravel::config();

    if !matches!(config.app.env, Environment::Local | Environment::Testing) {
        return None;
    }

    let url = std::fs::read_to_string(config.app.public_path("hot")).ok()?;
    let origin = url::Url::parse(url.trim()).ok()?.origin().ascii_serialization();
    let socket = origin.replacen("http", "ws", 1);

    Some((origin, socket))
}

/// Even when APP_URL still says http, a cookie given over HTTPS never travels without it.
fn secure_cookies(headers: &mut laravel::http::HeaderMap) -> laravel::Result<()> {
    let cookies: Vec<HeaderValue> = headers.get_all(header::SET_COOKIE).iter().cloned().collect();
    headers.remove(header::SET_COOKIE);

    for cookie in cookies {
        let text = cookie.to_str().unwrap_or_default();
        let is_secure = text
            .split(';')
            .any(|attribute| attribute.trim().eq_ignore_ascii_case("secure"));
        headers.append(
            header::SET_COOKIE,
            if is_secure {
                cookie
            } else {
                format!("{text}; Secure").try_into()?
            },
        );
    }

    Ok(())
}
