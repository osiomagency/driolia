//! What stands before every page: the host, the addresses, the headers and the creation of the first account.

use laravel::db::Json;
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};

use app::models::{AccessRules, Server, SignInLevel, User};

const OUTSIDE: [u8; 4] = [198, 51, 100, 9];

fn public_app() -> Application {
    app::testing::configure()
        .with_env("APP_URL", "https://panel.example.com")
        .create()
}

fn public_app_behind_a_proxy() -> Application {
    app::testing::configure()
        .with_env("APP_URL", "https://panel.example.com")
        .with_env("PANEL_TRUSTED_PROXIES", "10.0.0.1")
        .create()
}

fn public_app_with_allow_list() -> Application {
    app::testing::configure()
        .with_env("APP_URL", "https://panel.example.com")
        .with_env("PANEL_ALLOWED_EMAILS", "noa@example.com")
        .with_envs([("GITHUB_CLIENT_ID", "id"), ("GITHUB_CLIENT_SECRET", "secret")])
        .create()
}

async fn allow(networks: &[&str]) -> laravel::Result<AccessRules> {
    create!(AccessRules {
        sign_in: SignInLevel::Password,
        idle_minutes: 720,
        allowed_networks: Json(networks.iter().map(|network| (*network).to_owned()).collect()),
        warns_of_new_devices: true,
    })
    .await
}

fn header(response: &TestResponse, name: &str) -> String {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

#[laravel::test]
async fn only_the_allowed_addresses_reach_anything(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    allow(&["203.0.113.0/24", "2001:db8:1::/48"]).await?;

    for path in [
        "/login",
        "/",
        "/nowhere",
        "/robots.txt",
        "/api/v1/me",
        "/forgot-password",
    ] {
        let refused = app.get(path).acting_as(&user).with_ip(OUTSIDE).await;
        refused.assert_forbidden();
        assert_eq!(refused.text(), "Accès refusé.\n", "{path}");
        assert!(header(&refused, "set-cookie").is_empty(), "{path}");
    }

    for ip in ["203.0.113.77", "::ffff:203.0.113.77", "2001:db8:1:5::9"] {
        app.get("/login")
            .with_ip(ip.parse::<std::net::IpAddr>().unwrap())
            .await
            .assert_ok();
    }

    app.get("/login")
        .with_ip("2001:db8:2::9".parse::<std::net::IpAddr>().unwrap())
        .await
        .assert_forbidden();

    Ok(())
}

#[laravel::test]
async fn servers_and_the_health_check_come_from_anywhere(app: Application) -> laravel::Result<()> {
    allow(&["203.0.113.7"]).await?;
    let server = Server::factory().pending().create().await?;

    app.get("/up").with_ip(OUTSIDE).await.assert_ok();
    app.get(format!("/connect/{}", server.connect_token.as_deref().unwrap()))
        .with_ip(OUTSIDE)
        .await
        .assert_ok();
    // Refused for want of a key, not for its address.
    app.get("/agent/sessions").with_ip(OUTSIDE).await.assert_unauthorized();
    // Nothing else hides behind these prefixes.
    app.get("/agents").with_ip(OUTSIDE).await.assert_forbidden();
    app.get("/connected").with_ip(OUTSIDE).await.assert_forbidden();

    Ok(())
}

#[laravel::test(app = public_app_behind_a_proxy)]
async fn only_a_declared_proxy_can_say_where_a_visitor_comes_from(app: Application) -> laravel::Result<()> {
    allow(&["203.0.113.7"]).await?;
    let from = |peer: [u8; 4], forwarded: &str| -> TestRequest {
        app.get("https://panel.example.com/login")
            .with_ip(peer)
            .header("X-Forwarded-For", forwarded)
            .header("X-Real-IP", forwarded)
            .header("Forwarded", format!("for={forwarded}"))
            .header("CF-Connecting-IP", forwarded)
    };

    from([10, 0, 0, 1], "203.0.113.7").await.assert_redirect();
    from([10, 0, 0, 1], "198.51.100.9").await.assert_forbidden();
    // The proxy adds the real address after what the visitor sent.
    from([10, 0, 0, 1], "203.0.113.7, 198.51.100.9")
        .await
        .assert_forbidden();
    from(OUTSIDE, "203.0.113.7").await.assert_forbidden();

    Ok(())
}

#[laravel::test]
async fn a_request_for_another_host_is_refused(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;

    for host in [
        "evil.example",
        "localhost.evil.example",
        "192.168.1.4",
        "127.0.0.1.nip.io",
    ] {
        let refused = app.get(format!("http://{host}/login")).await;
        assert_eq!(refused.status(), 400, "{host}");
        assert_eq!(refused.text(), "Requête refusée.\n");
    }

    for host in ["localhost:8000", "127.0.0.1:8000", "[::1]:8000"] {
        app.get(format!("http://{host}/login")).await.assert_ok();
    }

    app.post("http://evil.example/forgot-password")
        .form([("email", "noa@example.com")])
        .await
        .assert_status(400);
    app.get("/login")
        .header("X-Forwarded-Host", "evil.example")
        .await
        .assert_ok()
        .assert_dont_see("evil.example");

    Ok(())
}

#[laravel::test(app = public_app)]
async fn a_public_panel_answers_to_its_own_name_only(app: Application) -> laravel::Result<()> {
    User::factory().create().await?;

    app.get("https://panel.example.com/login")
        .with_ip(OUTSIDE)
        .await
        .assert_ok();
    app.get("https://autre.example.com/login")
        .with_ip(OUTSIDE)
        .await
        .assert_status(400);
    app.get("https://faux-panel.example.com/login")
        .with_ip(OUTSIDE)
        .await
        .assert_status(400);
    // The local names are for the machine itself.
    app.get("http://localhost:8000/login")
        .with_ip(OUTSIDE)
        .await
        .assert_status(400);
    app.get("http://localhost:8000/login").await.assert_ok();

    Ok(())
}

#[laravel::test]
async fn every_answer_carries_a_strict_policy(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    for path in ["/", "/login", "/nowhere", "/robots.txt", "/api/v1/me"] {
        let response = app.get(path).acting_as(&user).await;
        let policy = header(&response, "content-security-policy");
        let scripts = policy
            .split("; ")
            .find(|directive| directive.starts_with("script-src"))
            .unwrap();

        assert!(scripts.starts_with("script-src 'self' 'nonce-"), "{path}: {scripts}");
        assert!(!scripts.contains("unsafe"), "{path}: {scripts}");
        assert!(policy.contains("default-src 'none'") && policy.contains("frame-ancestors 'none'"));
        assert_eq!(header(&response, "x-frame-options"), "DENY");
        assert_eq!(header(&response, "x-content-type-options"), "nosniff");
        assert_eq!(header(&response, "referrer-policy"), "same-origin");
        assert!(header(&response, "permissions-policy").contains("publickey-credentials-get=(self)"));
        assert!(header(&response, "x-robots-tag").contains("noindex"));
        assert!(
            header(&response, "strict-transport-security").is_empty(),
            "not over HTTP"
        );
    }

    let first = app.get("/").acting_as(&user).await;
    let second = app.get("/").acting_as(&user).await;
    let policy = header(&first, "content-security-policy");
    let nonce = policy.split("'nonce-").nth(1).unwrap().split('\'').next().unwrap();

    assert!(first.text().contains(&format!(r#"<script nonce="{nonce}">"#)));
    assert_ne!(policy, header(&second, "content-security-policy"));
    assert_eq!(header(&first, "cache-control"), "no-store");

    Ok(())
}

#[laravel::test(app = public_app)]
async fn over_https_the_cookies_are_locked_to_the_panel(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;

    let response = app
        .post("https://panel.example.com/login")
        .form([
            ("email", "noa@example.com"),
            ("password", "password"),
            ("remember", "1"),
        ])
        .await;
    let cookies: Vec<_> = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|cookie| cookie.to_str().unwrap().to_owned())
        .collect();

    assert!(header(&response, "strict-transport-security").contains("max-age="));
    assert!(
        cookies.iter().any(|cookie| cookie.starts_with("__Host-")),
        "{cookies:?}"
    );
    assert!(
        cookies.iter().all(|cookie| !cookie.starts_with("remember_web=")),
        "{cookies:?}"
    );

    for cookie in cookies {
        assert!(
            ["; Secure", "; HttpOnly", "; SameSite=Lax", "; Path=/"]
                .iter()
                .all(|attribute| cookie.contains(attribute))
                && !cookie.contains("Domain="),
            "{cookie}"
        );
    }

    Ok(())
}

/// The policy refuses them all: a page that used one would be broken only in a browser.
#[test]
fn no_view_holds_code_that_the_policy_refuses() {
    let forbidden = regex::Regex::new(
        r#"(?i)<script(?:\s*>|\s+(?:type|defer|async)[^>]*>)|\son(?:click|change|submit|input|load|error|key\w+|mouse\w+)\s*=|\shx-on|hx-vals=["']js:|hx-trigger="[^"]*\["#,
    )
    .unwrap();
    let mut folders = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/resources/views"
    ))];
    let mut count = 0;

    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();

            if path.is_dir() {
                folders.push(path);
                continue;
            }

            let view = std::fs::read_to_string(&path).unwrap();
            assert!(
                forbidden.find(&view).is_none(),
                "{}: {:?}",
                path.display(),
                forbidden.find(&view)
            );
            count += 1;
        }
    }

    assert!(count > 40, "{count}");
}

#[laravel::test(app = public_app)]
async fn a_stranger_cannot_take_a_panel_nobody_owns_yet(app: Application) -> laravel::Result<()> {
    let form = [
        ("name", "Intrus"),
        ("email", "intrus@example.com"),
        ("password", "une-longue-phrase"),
        ("password_confirmation", "une-longue-phrase"),
    ];

    app.get("https://panel.example.com/register")
        .with_ip(OUTSIDE)
        .await
        .assert_forbidden()
        .assert_see("laravel panel:user")
        .assert_dont_see("Créer le compte");
    app.post("https://panel.example.com/register")
        .with_ip(OUTSIDE)
        .form(form)
        .await
        .assert_forbidden()
        .assert_guest();
    // A proxy on the same machine makes everybody look local.
    app.post("https://panel.example.com/register")
        .form(form)
        .await
        .assert_forbidden();

    assert_eq!(User::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn the_traces_of_a_tunnel_close_the_creation_of_the_first_account(app: Application) -> laravel::Result<()> {
    app.get("/register").await.assert_ok().assert_see("Créer le compte");

    for trace in ["Via", "X-Real-IP", "CF-Connecting-IP"] {
        app.get("/register")
            .header(trace, "198.51.100.9")
            .await
            .assert_forbidden();
    }

    app.get("/register").with_ip([192, 168, 1, 4]).await.assert_forbidden();

    Ok(())
}

#[laravel::test(app = public_app_with_allow_list)]
async fn a_listed_address_may_claim_a_public_panel_through_sso(app: Application) -> laravel::Result<()> {
    use laravel::auth::social::{self, Provider};

    let callback = "https://panel.example.com/auth/github/callback";
    let stranger = social::User::fake("7").verified_email("intrus@example.com");
    {
        let _social = social::fake().with(Provider::GITHUB, stranger);
        app.get(callback).with_ip(OUTSIDE).await.assert_guest();
    }

    let owner = social::User::fake("42").verified_email("noa@example.com");
    let _social = social::fake().with(Provider::GITHUB, owner);
    app.get(callback).with_ip(OUTSIDE).await.assert_authenticated();

    assert_eq!(User::query().count().await?, 1);

    Ok(())
}

fn public_app_with_github() -> Application {
    app::testing::configure()
        .with_env("APP_URL", "https://panel.example.com")
        .with_envs([("GITHUB_CLIENT_ID", "id"), ("GITHUB_CLIENT_SECRET", "secret")])
        .create()
}

#[laravel::test(app = public_app_with_github)]
async fn without_a_list_nobody_claims_a_public_panel_through_sso(app: Application) -> laravel::Result<()> {
    use laravel::auth::social::{self, Provider};

    let stranger = social::User::fake("7").verified_email("intrus@example.com");
    let _social = social::fake().with(Provider::GITHUB, stranger);

    app.get("https://panel.example.com/auth/github/callback")
        .with_ip(OUTSIDE)
        .await
        .assert_guest();

    assert_eq!(User::query().count().await?, 0);

    Ok(())
}
