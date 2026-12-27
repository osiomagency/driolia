use laravel::auth::TwoFactorCredentials;
use laravel::auth::social::{self, Provider};
use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::User;
use app::testing::create_asking_to_confirm;

const PASSWORD_QUESTION: &str = "Nouveau mot de passe (12 caractères au moins)";

fn app_with_github() -> Application {
    app::testing::configure()
        .with_envs([("GITHUB_CLIENT_ID", "id"), ("GITHUB_CLIENT_SECRET", "secret")])
        .create()
}

async fn protected_user(credentials: &TwoFactorCredentials) -> laravel::Result<User> {
    create!(User::factory() { email: "noa@example.com", two_factor: credentials }).await
}

#[laravel::test]
async fn it_is_turned_on_with_a_code(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    let setup = app.post("/account/two-factor").acting_as(&user).await;
    setup.assert_redirect_to("/account/sign-in");

    app.get("/account/sign-in")
        .acting_as(&user)
        .with_cookies_from(&setup)
        .await
        .assert_ok()
        .assert_see_html("<svg")
        .assert_see("Impossible de scanner ?");
    assert!(!User::find_or_fail(user.id).await?.has_two_factor());

    let confirmed = app
        .put("/account/two-factor")
        .acting_as(&user)
        .with_cookies_from(&setup)
        .form([("code", setup.two_factor_code())])
        .await;
    confirmed.assert_redirect_to("/account/sign-in");

    let user = User::find_or_fail(user.id).await?;
    let codes = user.two_factor.as_ref().unwrap().recovery_codes();
    assert_eq!(codes.len(), 8);

    // The codes are shown once.
    app.get("/account/sign-in")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .await
        .assert_see(&codes[0].to_string());
    app.get("/account/sign-in")
        .acting_as(&user)
        .await
        .assert_see("Il te reste 8 codes de secours.")
        .assert_dont_see(&codes[0].to_string());

    Ok(())
}

#[laravel::test(app = create_asking_to_confirm)]
async fn a_wrong_password_or_a_wrong_code_changes_nothing(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let confirm = async |password: &str| {
        app.post("/confirm")
            .acting_as(&user)
            .form([("password", password)])
            .await
    };

    // Without the password the setup does not start.
    app.post("/account/two-factor")
        .acting_as(&user)
        .await
        .assert_redirect_to("/confirm");
    let refused = confirm("autre").await;
    refused.assert_invalid_messages(&[("password", "Mot de passe incorrect.")]);
    app.post("/account/two-factor")
        .acting_as(&user)
        .with_cookies_from(&refused)
        .await
        .assert_redirect_to("/confirm")
        .assert_session_missing("auth.two_factor_setup");

    let confirmed = confirm("password").await;
    let setup = app
        .post("/account/two-factor")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .await;
    setup.assert_redirect_to("/account/sign-in");
    app.put("/account/two-factor")
        .acting_as(&user)
        .with_cookies_from(&setup)
        .form([("code", "abcdef")])
        .await
        .assert_invalid(&["code"]);

    assert!(!User::find_or_fail(user.id).await?.has_two_factor());

    Ok(())
}

#[laravel::test]
async fn signing_in_asks_for_the_code(app: Application) -> laravel::Result<()> {
    let credentials = TwoFactorCredentials::generate()?;
    let user = protected_user(&credentials).await?;

    let login = app
        .post("/login")
        .form([("email", "noa@example.com"), ("password", "password")])
        .await;
    login.assert_redirect_to("/two-factor-challenge").assert_guest();

    app.get("/two-factor-challenge")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_see("Entre ton code");
    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .form([("code", "abcdef")])
        .await
        .assert_invalid_messages(&[("code", "Ce code de double authentification n'est pas valide.")])
        .assert_guest();
    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .form([("code", credentials.current_code())])
        .await
        .assert_redirect_to("/")
        .assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test]
async fn a_recovery_code_signs_in_too(app: Application) -> laravel::Result<()> {
    let credentials = TwoFactorCredentials::generate()?;
    let user = protected_user(&credentials).await?;
    let login = app
        .post("/login")
        .form([("email", "noa@example.com"), ("password", "password")])
        .await;

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .form([("code", credentials.recovery_codes()[0].to_string())])
        .await
        .assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test(app = app_with_github)]
async fn sso_does_not_get_around_it(app: Application) -> laravel::Result<()> {
    protected_user(&TwoFactorCredentials::generate()?).await?;
    let _social = social::fake().with(
        Provider::GITHUB,
        social::User::fake("42").verified_email("noa@example.com"),
    );

    app.get("/auth/github/callback")
        .await
        .assert_redirect_to("/two-factor-challenge")
        .assert_guest();

    Ok(())
}

#[laravel::test]
async fn the_challenge_needs_a_login_first(app: Application) -> laravel::Result<()> {
    User::factory().create().await?;

    app.get("/two-factor-challenge").await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = create_asking_to_confirm)]
async fn turning_it_off_or_renewing_the_codes_asks_for_the_password(app: Application) -> laravel::Result<()> {
    let credentials = TwoFactorCredentials::generate()?;
    let user = protected_user(&credentials).await?;
    let confirm = async |password: &str, code: &str| {
        app.post("/confirm")
            .acting_as(&user)
            .form([("password", password), ("code", code)])
            .await
    };

    app.delete("/account/two-factor")
        .acting_as(&user)
        .await
        .assert_redirect_to("/confirm");
    app.post("/account/two-factor/recovery-codes")
        .acting_as(&user)
        .await
        .assert_redirect_to("/confirm");
    let refused = confirm("", &credentials.current_code()).await;
    refused.assert_invalid(&["password"]);
    app.delete("/account/two-factor")
        .acting_as(&user)
        .with_cookies_from(&refused)
        .await
        .assert_redirect_to("/confirm");
    let unchanged = User::find_or_fail(user.id).await?;
    assert_eq!(
        unchanged.two_factor.as_ref().unwrap().recovery_codes(),
        credentials.recovery_codes()
    );

    let confirmed = confirm("password", &credentials.current_code()).await;
    let user = User::find_or_fail(user.id).await?;
    app.post("/account/two-factor/recovery-codes")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .await
        .assert_redirect_to("/account/sign-in");
    let renewed = User::find_or_fail(user.id).await?;
    assert_ne!(
        renewed.two_factor.as_ref().unwrap().recovery_codes(),
        credentials.recovery_codes()
    );

    app.delete("/account/two-factor")
        .acting_as(&renewed)
        .with_cookies_from(&confirmed)
        .await
        .assert_redirect_to("/account/sign-in");
    assert!(!User::find_or_fail(user.id).await?.has_two_factor());

    Ok(())
}

#[laravel::test]
async fn the_command_turns_it_off_only_when_asked(app: Application) -> laravel::Result<()> {
    let user = protected_user(&TwoFactorCredentials::generate()?).await?;

    app.command("panel:user noa@example.com")
        .expects_password(PASSWORD_QUESTION, "une-longue-phrase")
        .await
        .assert_successful();
    assert!(User::find_or_fail(user.id).await?.has_two_factor());

    app.command("panel:user noa@example.com --without-two-factor")
        .expects_password(PASSWORD_QUESTION, "une-longue-phrase")
        .await
        .assert_successful();
    assert!(!User::find_or_fail(user.id).await?.has_two_factor());

    Ok(())
}
