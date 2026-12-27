use laravel::model::create;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;

use app::models::User;

const WRONG_CREDENTIALS: (&str, &str) = ("email", "Adresse e-mail ou mot de passe incorrect.");

fn app_with_allow_list() -> Application {
    app::testing::configure()
        .with_env("PANEL_ALLOWED_EMAILS", "autre@example.com")
        .create()
}

async fn noa() -> laravel::Result<User> {
    create!(User::factory() { email: "noa@example.com" }).await
}

async fn sign_in(app: &Application, email: &str, password: &str) -> TestResponse {
    app.post("/login")
        .from("/login")
        .form([("email", email), ("password", password)])
        .await
}

#[laravel::test]
async fn signs_in_with_an_email_and_a_password(app: Application) -> laravel::Result<()> {
    let user = noa().await?;

    sign_in(&app, "Noa@Example.com", "password")
        .await
        .assert_redirect_to("/")
        .assert_authenticated_as(&user);

    assert!(User::find_or_fail(user.id).await?.last_login_at.is_some());

    Ok(())
}

#[laravel::test]
async fn returns_to_the_page_that_was_asked_for(app: Application) -> laravel::Result<()> {
    noa().await?;
    let guest = app.get("/monitors").await;
    guest.assert_redirect_to("/login");

    app.post("/login")
        .with_cookies_from(&guest)
        .form([("email", "noa@example.com"), ("password", "password")])
        .await
        .assert_redirect_to("/monitors");

    Ok(())
}

#[laravel::test]
async fn the_session_gets_a_new_id_at_sign_in(app: Application) -> laravel::Result<()> {
    noa().await?;
    let guest = app.get("/login").await;

    let signed_in = app
        .post("/login")
        .with_cookies_from(&guest)
        .form([("email", "noa@example.com"), ("password", "password")])
        .await;

    app.get("/account").with_cookies_from(&signed_in).await.assert_ok();
    app.get("/account")
        .with_cookies_from(&guest)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn a_wrong_password_and_an_unknown_address_get_the_same_answer(app: Application) -> laravel::Result<()> {
    noa().await?;

    for email in ["noa@example.com", "inconnu@example.com"] {
        sign_in(&app, email, "mauvais")
            .await
            .assert_redirect_back_with_errors(&["email"])
            .assert_invalid_messages(&[WRONG_CREDENTIALS])
            .assert_guest();
    }

    Ok(())
}

#[laravel::test]
async fn an_account_without_a_password_cannot_sign_in_with_an_empty_one(app: Application) -> laravel::Result<()> {
    User::factory().create().await?;
    create!(User::factory().invited() { email: "sso@example.com", provider: "github", provider_id: "42" }).await?;

    sign_in(&app, "sso@example.com", "")
        .await
        .assert_invalid_messages(&[("password", "Indique ton mot de passe.")])
        .assert_guest();
    sign_in(&app, "sso@example.com", "null")
        .await
        .assert_invalid_messages(&[WRONG_CREDENTIALS])
        .assert_guest();

    Ok(())
}

#[laravel::test]
async fn five_wrong_passwords_block_further_attempts_for_a_minute(app: Application) -> laravel::Result<()> {
    noa().await?;
    app.freeze_time();

    for _ in 0..5 {
        sign_in(&app, "noa@example.com", "mauvais")
            .await
            .assert_invalid_messages(&[WRONG_CREDENTIALS]);
    }

    sign_in(&app, "noa@example.com", "password")
        .await
        .assert_invalid_messages(&[("email", "Trop de tentatives. Réessaie dans")])
        .assert_guest();

    app.travel(61.seconds());
    sign_in(&app, "noa@example.com", "password")
        .await
        .assert_authenticated();

    Ok(())
}

#[laravel::test(app = app_with_allow_list)]
async fn an_account_outside_the_allow_list_cannot_sign_in(app: Application) -> laravel::Result<()> {
    noa().await?;

    sign_in(&app, "noa@example.com", "password")
        .await
        .assert_invalid_messages(&[WRONG_CREDENTIALS])
        .assert_guest();

    Ok(())
}

#[laravel::test]
async fn the_password_is_not_put_back_in_the_form(app: Application) -> laravel::Result<()> {
    User::factory().create().await?;

    app.post("/login")
        .from("/login")
        .form([("email", "noa@example.com"), ("password", "mon-secret")])
        .follow_redirects()
        .await
        .assert_ok()
        .assert_see_html("value=\"noa@example.com\"")
        .assert_dont_see("mon-secret");

    Ok(())
}

#[laravel::test]
async fn signing_out_closes_the_session(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.post("/logout")
        .acting_as(&user)
        .await
        .assert_redirect_to("/login")
        .assert_guest();

    Ok(())
}

#[laravel::test(app = app_with_allow_list)]
async fn an_account_removed_from_the_allow_list_is_signed_out(app: Application) -> laravel::Result<()> {
    let user = noa().await?;

    app.get("/account")
        .acting_as(&user)
        .await
        .assert_redirect_to("/login")
        .assert_invalid_messages(&[("sso", "Ce compte n'est plus autorisé à utiliser le panel.")])
        .assert_guest();

    Ok(())
}
