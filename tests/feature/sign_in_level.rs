//! What an account may do when it signs in with less than the panel asks for, and how nobody ends up locked out.

use laravel::auth::social::{self, Provider};
use laravel::auth::{PersonalAccessToken, TwoFactorCredentials};
use laravel::model::{create, update};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::json;

use app::http::middleware::{COMPLIANCE_ROUTES, route_name};
use app::models::{AccessRules, Passkey, Role, SignInLevel, User};
use app::services::recovery_codes;

use crate::authenticator::Authenticator;

const PASSWORD_QUESTION: &str = "Nouveau mot de passe (12 caractères au moins)";

fn app_with_github() -> Application {
    app::testing::configure()
        .with_envs([("GITHUB_CLIENT_ID", "id"), ("GITHUB_CLIENT_SECRET", "secret")])
        .create()
}

async fn noa() -> laravel::Result<User> {
    create!(User::factory() { email: "noa@example.com" }).await
}

async fn ask_for(level: SignInLevel) -> laravel::Result<()> {
    create!(AccessRules {
        sign_in: level,
        idle_minutes: AccessRules::DEFAULT_IDLE_MINUTES,
        warns_of_new_devices: false,
    })
    .await?;

    Ok(())
}

async fn sign_in(app: &Application, password: &str) -> TestResponse {
    app.post("/login")
        .form([("email", "noa@example.com"), ("password", password)])
        .await
}

async fn opens(app: &Application, session: &TestResponse, path: &str) -> bool {
    app.get(path).with_cookies_from(session).await.status() == 200
}

async fn codes_of(user: &User) -> laravel::Result<Vec<String>> {
    Ok(recovery_codes::remaining(&User::find_or_fail(user.id).await?).to_vec())
}

/// An account that refuses its password, with a passkey and recovery codes.
async fn only_with_passkeys(app: &Application, user: &User, phone: &mut Authenticator) -> laravel::Result<()> {
    phone.enroll(app, user, "iPhone").await?;
    let session = phone.sign_in(app).await;
    app.post("/account/two-factor/recovery-codes")
        .with_cookies_from(&session)
        .await;
    app.put("/account/sign-in")
        .with_cookies_from(&session)
        .form([("only_passkeys", "1")])
        .await
        .assert_redirect_to("/account/sign-in");
    assert!(User::find_or_fail(user.id).await?.only_passkeys);

    Ok(())
}

#[laravel::test]
async fn without_a_rule_a_password_opens_everything(app: Application) -> laravel::Result<()> {
    noa().await?;
    let session = sign_in(&app, "password").await;

    session.assert_redirect_to("/");
    for path in ["/", "/account", "/account/sign-in", "/users", "/api-tokens"] {
        assert!(opens(&app, &session, path).await, "{path}");
    }

    Ok(())
}

#[laravel::test]
async fn an_account_below_the_rule_reaches_nothing_else(app: Application) -> laravel::Result<()> {
    noa().await?;
    ask_for(SignInLevel::TwoSteps).await?;
    let session = sign_in(&app, "password").await;
    let mut closed = 0;

    for route in app.routes().iter() {
        let name = route_name(&route.handler).to_owned();
        let is_signed_in = route
            .middleware
            .iter()
            .any(|middleware| middleware.ends_with("ensure_panel_access"));

        if !is_signed_in {
            continue;
        }

        assert!(
            route
                .middleware
                .iter()
                .any(|name| name.ends_with("ensure_sign_in_level")),
            "{name}"
        );

        if COMPLIANCE_ROUTES.contains(&name.as_str()) {
            continue;
        }

        let path = route
            .uri
            .split('/')
            .map(|part| if part.starts_with('{') { "1" } else { part })
            .collect::<Vec<_>>()
            .join("/");
        let call = || match route.methods[0].as_str() {
            "GET" => app.get(&path),
            "POST" => app.post(&path),
            "PUT" => app.put(&path),
            "PATCH" => app.patch(&path),
            _ => app.delete(&path),
        };

        call()
            .with_cookies_from(&session)
            .await
            .assert_redirect_to("/sign-in-requirement");
        call()
            .with_cookies_from(&session)
            .header("hx-request", "true")
            .await
            .assert_status(403)
            .assert_header("hx-redirect", "http://localhost:8000/sign-in-requirement");
        call()
            .with_cookies_from(&session)
            .header("accept", "application/json")
            .await
            .assert_status(403)
            .assert_json_path("confirm_url", "http://localhost:8000/sign-in-requirement");
        closed += 1;
    }

    assert!(closed > 90, "{closed}");
    app.get("/sign-in-requirement")
        .with_cookies_from(&session)
        .await
        .assert_ok()
        .assert_see("Protège ton compte")
        .assert_see("Utiliser une application de codes")
        .assert_dont_see("Vue d'ensemble");

    Ok(())
}

#[laravel::test]
async fn a_passkey_made_there_opens_the_panel(app: Application) -> laravel::Result<()> {
    noa().await?;
    ask_for(SignInLevel::Passkey).await?;
    let session = sign_in(&app, "password").await;

    app.get("/sign-in-requirement")
        .with_cookies_from(&session)
        .await
        .assert_ok()
        .assert_dont_see("Utiliser une application de codes");
    // An application is not enough.
    app.post("/account/two-factor")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/sign-in-requirement");

    let challenge = app
        .post("/account/passkeys/challenge")
        .with_cookies_from(&session)
        .await;
    let credential = Authenticator::new().make(&challenge.assert_ok().json());
    app.post("/account/passkeys")
        .with_cookies_from(&session)
        .json(json!({ "name": "iPhone", "credential": credential }))
        .await
        .assert_ok()
        .assert_json_path("redirect", "http://localhost:8000");
    assert!(opens(&app, &session, "/").await);

    // Another session, opened with the password, has to show it.
    let session = sign_in(&app, "password").await;
    app.get("/")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/confirm");
    // And must not add its own.
    app.post("/account/passkeys/challenge")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/confirm");

    Ok(())
}

#[laravel::test]
async fn an_application_made_there_opens_the_panel(app: Application) -> laravel::Result<()> {
    noa().await?;
    ask_for(SignInLevel::TwoSteps).await?;
    let session = sign_in(&app, "password").await;

    let setup = app.post("/account/two-factor").with_cookies_from(&session).await;
    setup.assert_redirect_to("/sign-in-requirement");
    app.get("/sign-in-requirement")
        .with_cookies_from(&session)
        .await
        .assert_see_html("<svg")
        .assert_see("Impossible de scanner ?");
    let session = app
        .put("/account/two-factor")
        .with_cookies_from(&session)
        .form([("code", setup.two_factor_code())])
        .await;
    session.assert_redirect_to("/account/sign-in");
    assert!(opens(&app, &session, "/").await);

    Ok(())
}

#[laravel::test]
async fn a_code_or_a_passkey_is_enough_for_two_steps(app: Application) -> laravel::Result<()> {
    let credentials = TwoFactorCredentials::generate()?;
    let user = create!(User::factory() { email: "noa@example.com", two_factor: &credentials }).await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;
    ask_for(SignInLevel::TwoSteps).await?;

    let session = sign_in(&app, "password").await;
    let session = app
        .post("/two-factor-challenge")
        .with_cookies_from(&session)
        .form([("code", credentials.current_code())])
        .await;
    session.assert_redirect_to("/");
    assert!(opens(&app, &session, "/").await);

    let session = phone.sign_in(&app).await;
    assert!(opens(&app, &session, "/").await);

    Ok(())
}

#[laravel::test(app = app_with_github)]
async fn sso_does_not_get_around_the_rule(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory().invited() {
        email: "noa@example.com",
        provider: "github",
        provider_id: "42",
    })
    .await?;
    ask_for(SignInLevel::TwoSteps).await?;
    let _social = social::fake().with(
        Provider::GITHUB,
        social::User::fake("42").verified_email("noa@example.com"),
    );

    let session = app.get("/auth/github/callback").await;
    session.assert_authenticated_as(&user);
    app.get("/")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/sign-in-requirement");
    app.get("/sign-in-requirement")
        .with_cookies_from(&session)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test]
async fn the_tokens_of_the_api_go_on_but_no_new_one_is_made(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    ask_for(SignInLevel::Passkey).await?;

    app.get("/api/v1/me")
        .acting_as(&user)
        .with_scopes(["state"])
        .await
        .assert_ok();
    let session = sign_in(&app, "password").await;
    app.post("/api-tokens")
        .with_cookies_from(&session)
        .form([("name", "Script"), ("access", "state"), ("lifetime", "30")])
        .await
        .assert_redirect_to("/sign-in-requirement");
    assert!(PersonalAccessToken::of(&user).await?.is_empty());

    Ok(())
}

#[laravel::test]
async fn an_account_can_refuse_its_password(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    only_with_passkeys(&app, &user, &mut phone).await?;

    // Neither the right password nor a wrong one says anything.
    let right = sign_in(&app, "password").await;
    let wrong = sign_in(&app, "mauvais").await;
    for response in [&right, &wrong] {
        response
            .assert_invalid_messages(&[("email", "Adresse e-mail ou mot de passe incorrect.")])
            .assert_guest();
    }

    phone.sign_in(&app).await.assert_authenticated_as(&user);

    // Back to the password, from a session that has the passkey.
    let session = phone.sign_in(&app).await;
    app.put("/account/sign-in").with_cookies_from(&session).await;
    sign_in(&app, "password").await.assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test]
async fn refusing_the_password_needs_a_way_back(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    let refuse = async |session: &TestResponse| {
        app.put("/account/sign-in")
            .with_cookies_from(session)
            .form([("only_passkeys", "1")])
            .await
    };

    refuse(&sign_in(&app, "password").await)
        .await
        .assert_invalid(&["only_passkeys"]);
    phone.enroll(&app, &user, "iPhone").await?;
    refuse(&phone.sign_in(&app).await)
        .await
        .assert_invalid(&["only_passkeys"]);
    Authenticator::new().enroll(&app, &user, "Mac").await?;
    // With what is needed, but from a session that never showed a passkey.
    refuse(&sign_in(&app, "password").await)
        .await
        .assert_invalid(&["only_passkeys"]);
    assert!(!User::find_or_fail(user.id).await?.only_passkeys);

    refuse(&phone.sign_in(&app).await).await;
    assert!(User::find_or_fail(user.id).await?.only_passkeys);

    Ok(())
}

#[laravel::test]
async fn the_last_protection_cannot_be_removed(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    only_with_passkeys(&app, &user, &mut phone).await?;
    let first = Passkey::query().first_or_fail().await?;
    let session = phone.sign_in(&app).await;
    let remove = async |passkey: &Passkey| {
        app.delete(format!("/account/passkeys/{}", passkey.id))
            .with_cookies_from(&session)
            .await
    };

    remove(&first).await.assert_invalid(&["passkeys"]);

    let mut user = User::find_or_fail(user.id).await?;
    update!(user { only_passkeys: false }).await?;
    ask_for(SignInLevel::Passkey).await?;
    remove(&first).await.assert_invalid(&["passkeys"]);
    assert_eq!(Passkey::query().count().await?, 1);

    Ok(())
}

#[laravel::test]
async fn the_application_cannot_be_turned_off_under_the_rule(app: Application) -> laravel::Result<()> {
    let credentials = TwoFactorCredentials::generate()?;
    let user = create!(User::factory() { email: "noa@example.com", two_factor: &credentials }).await?;
    ask_for(SignInLevel::TwoSteps).await?;
    let session = sign_in(&app, "password").await;
    let session = app
        .post("/two-factor-challenge")
        .with_cookies_from(&session)
        .form([("code", credentials.current_code())])
        .await;

    app.delete("/account/two-factor")
        .with_cookies_from(&session)
        .await
        .assert_invalid(&["two_factor"]);
    assert!(User::find_or_fail(user.id).await?.has_two_factor());

    Ok(())
}

#[laravel::test]
async fn a_recovery_code_lets_a_lost_passkey_be_replaced(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    only_with_passkeys(&app, &user, &mut Authenticator::new()).await?;
    let code = codes_of(&user).await?.remove(0);

    let session = app
        .post("/login/recovery")
        .form([
            ("email", "noa@example.com"),
            ("password", "password"),
            ("recovery_code", &code),
        ])
        .await;
    session.assert_authenticated_as(&user);
    app.get("/")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/sign-in-requirement");
    app.get("/sign-in-requirement")
        .with_cookies_from(&session)
        .await
        .assert_ok()
        .assert_see("Tu es entré avec un code de secours.");

    let mut tablet = Authenticator::new();
    let challenge = app
        .post("/account/passkeys/challenge")
        .with_cookies_from(&session)
        .await;
    let credential = tablet.make(&challenge.assert_ok().json());
    app.post("/account/passkeys")
        .with_cookies_from(&session)
        .json(json!({ "name": "iPad", "credential": credential }))
        .await
        .assert_ok();
    assert!(opens(&app, &session, "/").await);
    tablet.sign_in(&app).await.assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test]
async fn the_machine_always_lets_its_owner_back_in(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() {
        email: "noa@example.com",
        two_factor: &TwoFactorCredentials::generate()?,
    })
    .await?;
    let mut phone = Authenticator::new();
    only_with_passkeys(&app, &user, &mut phone).await?;
    ask_for(SignInLevel::Passkey).await?;
    let on_the_phone = phone.sign_in(&app).await;
    assert!(opens(&app, &on_the_phone, "/").await);

    app.command("panel:user noa@example.com")
        .expects_password(PASSWORD_QUESTION, "une-longue-phrase")
        .await
        .assert_successful()
        .assert_output_contains("il accepte de nouveau le mot de passe")
        .assert_output_contains("--without-two-factor")
        .assert_output_contains("--without-passkeys");
    let updated = User::find_or_fail(user.id).await?;
    assert!(!updated.only_passkeys && updated.has_two_factor());
    assert_eq!(Passkey::query().count().await?, 1);

    app.command("panel:user noa@example.com --without-two-factor --without-passkeys")
        .expects_password(PASSWORD_QUESTION, "une-longue-phrase")
        .await
        .assert_successful()
        .assert_output_contains("laravel panel:reset-sign-in");
    assert_eq!(Passkey::query().count().await?, 0);
    assert!(codes_of(&user).await?.is_empty());
    assert!(!opens(&app, &on_the_phone, "/").await);

    // The rule still holds, and lets a new passkey be made.
    let session = sign_in(&app, "une-longue-phrase").await;
    app.get("/")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/sign-in-requirement");

    app.command("panel:reset-sign-in").await.assert_successful();
    assert_eq!(AccessRules::sign_in_level().await?, SignInLevel::Password);
    assert!(opens(&app, &session, "/").await);
    app.command("panel:reset-sign-in").await.assert_successful();

    Ok(())
}

#[laravel::test]
async fn a_remembered_browser_shows_its_passkey_again(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;
    ask_for(SignInLevel::Passkey).await?;

    // Signed in without any proof in the session, as the remember cookie does.
    app.get("/").acting_as(&user).await.assert_redirect_to("/confirm");
    app.get("/confirm")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Encore une étape")
        .assert_see("Utiliser une clé d'accès");

    let session = sign_in(&app, "password").await;
    phone
        .confirm(&app, &session)
        .await
        .assert_ok()
        .assert_json_path("redirect", "/");
    assert!(opens(&app, &session, "/").await);

    Ok(())
}

#[laravel::test]
async fn a_limited_role_manages_its_own_passkeys(app: Application) -> laravel::Result<()> {
    let role = Role::factory().create().await?;
    let user = create!(User::factory().with_role(&role) { email: "noa@example.com" }).await?;
    let passkey = Authenticator::new().enroll(&app, &user, "iPhone").await?;

    app.delete(format!("/account/passkeys/{}", passkey.id))
        .acting_as(&user)
        .await
        .assert_redirect_to("/account/sign-in");
    assert_eq!(Passkey::query().count().await?, 0);

    Ok(())
}
