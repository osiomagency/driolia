//! Proving again who you are before what is sensitive.

use std::collections::BTreeSet;

use laravel::auth::TwoFactorCredentials;
use laravel::model::create;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;

use app::http::middleware::{CONFIRMED_ROUTES, ROUTES, route_name};
use app::models::{AccessEvent, AccessEventKind, Server, User};
use app::testing::{create_asking_to_confirm, fake_ssh};

use crate::authenticator::Authenticator;

const RESUMED: &str = "C'est bien toi. Rien n'a encore été fait : relance ton action.";

async fn noa() -> laravel::Result<User> {
    create!(User::factory() { email: "noa@example.com" }).await
}

/// A session opened with the password half an hour ago.
async fn old_session(app: &Application) -> TestResponse {
    let session = app
        .post("/login")
        .form([("email", "noa@example.com"), ("password", "password")])
        .await;
    app.travel(31.minutes());

    session
}

async fn confirm(app: &Application, session: &TestResponse, password: &str) -> TestResponse {
    app.post("/confirm")
        .with_cookies_from(session)
        .form([("password", password)])
        .await
}

fn path_of(uri: &str) -> String {
    uri.split('/')
        .map(|part| if part.starts_with('{') { "1" } else { part })
        .collect::<Vec<_>>()
        .join("/")
}

/// What is covered, in full: a sensitive route that is added has to appear here and in CONFIRMED_ROUTES.
#[laravel::test(app = create_asking_to_confirm)]
async fn everything_sensitive_asks_first(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    noa().await?;
    let session = old_session(&app).await;
    Server::factory().create().await?;

    let routes: Vec<_> = app
        .routes()
        .iter()
        .filter(|route| CONFIRMED_ROUTES.contains(&route_name(&route.handler)))
        .collect();
    let found: BTreeSet<_> = routes.iter().map(|route| route_name(&route.handler)).collect();
    let expected: BTreeSet<_> = [
        // Mon compte > Connexion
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
        // Who can enter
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
        // Servers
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
    ]
    .into();
    assert_eq!(found, expected);
    assert_eq!(CONFIRMED_ROUTES.len(), expected.len());

    for route in &routes {
        let name = route_name(&route.handler);
        assert!(ROUTES.iter().any(|(known, _)| *known == name), "{name}");
        assert!(
            route.middleware.iter().any(|name| name.ends_with("confirm_identity")),
            "{name}"
        );

        let path = path_of(&route.uri);
        let request = match route.methods[0].as_str() {
            "GET" => app.get(&path),
            "POST" => app.post(&path),
            "PUT" => app.put(&path),
            _ => app.delete(&path),
        };
        request.with_cookies_from(&session).await.assert_redirect_to("/confirm");
    }

    ssh.assert_nothing_ran();
    assert_eq!(Server::query().count().await?, 1);
    assert_eq!(User::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = create_asking_to_confirm)]
async fn signing_in_is_worth_a_confirmation_for_half_an_hour(app: Application) -> laravel::Result<()> {
    noa().await?;
    let session = app
        .post("/login")
        .form([("email", "noa@example.com"), ("password", "password")])
        .await;
    let page = async || app.get("/account/sign-in").with_cookies_from(&session).await;

    page().await.assert_ok();
    app.travel(29.minutes());
    page().await.assert_ok();
    app.travel(2.minutes());
    page().await.assert_redirect_to("/confirm");
    // The rest of the panel does not ask.
    app.get("/").with_cookies_from(&session).await.assert_ok();

    confirm(&app, &session, "password")
        .await
        .assert_redirect_to("/account/sign-in");
    page().await.assert_ok();

    Ok(())
}

#[laravel::test(app = create_asking_to_confirm)]
async fn a_form_comes_back_with_what_was_typed_but_no_secret(app: Application) -> laravel::Result<()> {
    noa().await?;
    let session = old_session(&app).await;

    app.post("/users")
        .from("/users")
        .with_cookies_from(&session)
        .form([
            ("name", "Alice"),
            ("email", "alice@example.com"),
            ("role_id", "2"),
            ("some_password", "s3cret"),
            ("api_token", "s3cret"),
        ])
        .await
        .assert_redirect_to("/confirm");
    assert_eq!(User::query().count().await?, 1);

    let confirmed = confirm(&app, &session, "password").await;
    confirmed
        .assert_redirect_to("/users")
        .assert_session_has("status", RESUMED)
        .assert_session_has_input("name", "Alice")
        .assert_session_has_input("email", "alice@example.com")
        .assert_session_missing_input("some_password")
        .assert_session_missing_input("api_token")
        .assert_session_missing_input("password");
    app.get("/users")
        .with_cookies_from(&session)
        .await
        .assert_see_html(r#"value="alice@example.com""#)
        .assert_see(RESUMED);

    // This time it goes through.
    app.post("/users")
        .from("/users")
        .with_cookies_from(&session)
        .form([("name", "Alice"), ("email", "alice@example.com"), ("role_id", "2")])
        .await
        .assert_redirect_to("/users");
    assert_eq!(User::query().count().await?, 2);

    Ok(())
}

#[laravel::test(app = create_asking_to_confirm)]
async fn htmx_json_and_a_websocket_are_told_in_their_own_way(app: Application) -> laravel::Result<()> {
    noa().await?;
    let server = Server::factory().create().await?;
    let session = old_session(&app).await;
    let page = format!("http://localhost:8000/servers/{}?tab=ssh", server.id);
    let path = format!("/servers/{}/ssh/keys", server.id);

    app.post(&path)
        .with_cookies_from(&session)
        .header("hx-request", "true")
        .header("hx-current-url", &page)
        .await
        .assert_status(423)
        .assert_header("hx-redirect", "http://localhost:8000/confirm");
    confirm(&app, &session, "password")
        .await
        .assert_redirect_to(format!("/servers/{}?tab=ssh", server.id));

    app.travel(31.minutes());
    let terminal = format!("/servers/{}/terminal", server.id);
    app.get(&terminal)
        .with_cookies_from(&session)
        .header("accept", "application/json")
        .header("referer", &page)
        .await
        .assert_status(423)
        .assert_json_path("message", "Confirme d'abord que c'est bien toi.")
        .assert_json_path("confirm_url", "http://localhost:8000/confirm");
    let refused = app
        .get(&terminal)
        .with_cookies_from(&session)
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .await;
    refused.assert_status(423);
    assert!(refused.header("location").is_none());

    Ok(())
}

#[laravel::test(app = create_asking_to_confirm)]
async fn the_way_back_stays_in_the_panel(app: Application) -> laravel::Result<()> {
    noa().await?;
    let session = old_session(&app).await;

    for page in ["https://evil.test/users", "http://localhost:8000//evil.test/users"] {
        app.post("/api-tokens")
            .with_cookies_from(&session)
            .header("referer", page)
            .form([("name", "Script")])
            .await
            .assert_redirect_to("/confirm");
        let back = confirm(&app, &session, "password").await;
        let url = back.header("location").unwrap().to_owned();
        assert!(url.starts_with('/') && !url.starts_with("//"), "{url}");
        app.travel(31.minutes());
    }

    Ok(())
}

#[laravel::test(app = create_asking_to_confirm)]
async fn a_wrong_password_confirms_nothing_and_five_block(app: Application) -> laravel::Result<()> {
    noa().await?;
    let session = old_session(&app).await;

    for _ in 0..5 {
        confirm(&app, &session, "mauvais")
            .await
            .assert_invalid_messages(&[("password", "Mot de passe incorrect.")]);
    }

    confirm(&app, &session, "password").await.assert_invalid(&["password"]);
    app.get("/account/sign-in")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/confirm");
    app.delete("/account/two-factor")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/confirm");

    app.travel(61.seconds());
    confirm(&app, &session, "password").await.assert_redirect();

    let events: Vec<_> = AccessEvent::query()
        .order_by(AccessEvent::id)
        .get()
        .await?
        .into_iter()
        .map(|event| (event.kind, event.detail.unwrap_or_default(), event.attempts))
        .collect();
    assert_eq!(
        events,
        [
            (AccessEventKind::SignedIn, "Mot de passe".to_owned(), 1),
            (AccessEventKind::Refused, "Confirmation refusée".to_owned(), 5),
            (AccessEventKind::Confirmed, "Mot de passe".to_owned(), 1),
        ]
    );

    Ok(())
}

#[laravel::test(app = create_asking_to_confirm)]
async fn the_application_asks_for_the_password_and_its_code(app: Application) -> laravel::Result<()> {
    let credentials = TwoFactorCredentials::generate()?;
    let user = create!(User::factory() { email: "noa@example.com", two_factor: &credentials }).await?;
    let send = async |password: &str, code: &str| {
        app.post("/confirm")
            .acting_as(&user)
            .form([("password", password), ("code", code)])
            .await
    };
    let refusal = "Mot de passe ou code incorrect.";

    app.get("/confirm")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Code de l'application")
        .assert_dont_see("Utiliser une clé d'accès");
    // The answer does not tell which one was wrong.
    send("password", "")
        .await
        .assert_invalid_messages(&[("password", refusal)]);
    send("password", "000000")
        .await
        .assert_invalid_messages(&[("password", refusal)]);
    send("mauvais", &credentials.current_code())
        .await
        .assert_invalid_messages(&[("password", refusal)]);
    send("password", &credentials.current_code())
        .await
        .assert_redirect_to("/");
    assert!(User::find_or_fail(user.id).await?.has_two_factor());

    Ok(())
}

#[laravel::test(app = create_asking_to_confirm)]
async fn a_passkey_confirms_and_only_one_of_the_account(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let other = create!(User::factory() { email: "autre@example.com" }).await?;
    let mut phone = Authenticator::new();
    let mut stranger = Authenticator::new();

    for (owner, device) in [(&user, &mut phone), (&other, &mut stranger)] {
        let session = app
            .post("/login")
            .form([("email", owner.email.as_str()), ("password", "password")])
            .await;
        let challenge = app
            .post("/account/passkeys/challenge")
            .with_cookies_from(&session)
            .await;
        let credential = device.make(&challenge.json());
        app.post("/account/passkeys")
            .with_cookies_from(&session)
            .json(serde_json::json!({ "name": "iPhone", "credential": credential }))
            .await
            .assert_ok();
    }

    let session = old_session(&app).await;
    stranger.confirm(&app, &session).await.assert_status(422);
    app.get("/account/sign-in")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/confirm");
    phone
        .confirm(&app, &session)
        .await
        .assert_ok()
        .assert_json_path("redirect", "/account/sign-in");
    app.get("/account/sign-in")
        .with_cookies_from(&session)
        .await
        .assert_ok();

    // What was signed to confirm does not sign in, nor the other way round.
    let challenge = app.post("/confirm/passkey/challenge").with_cookies_from(&session).await;
    let signed = phone.sign(&challenge.json());
    app.post("/login/passkey").json(signed).await.assert_guest();

    Ok(())
}

#[laravel::test(app = create_asking_to_confirm)]
async fn guests_have_nothing_to_confirm(app: Application) {
    app.get("/confirm").await.assert_redirect_to("/login");
    app.post("/confirm").await.assert_redirect_to("/login");
    app.post("/confirm/passkey").await.assert_redirect_to("/login");
}
