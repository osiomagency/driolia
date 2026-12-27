use laravel::auth::social::{self, Provider};
use laravel::model::create;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;

use app::models::User;

const GITHUB_KEYS: [(&str, &str); 2] = [("GITHUB_CLIENT_ID", "id"), ("GITHUB_CLIENT_SECRET", "secret")];
const GOOGLE_KEYS: [(&str, &str); 2] = [("GOOGLE_CLIENT_ID", "id"), ("GOOGLE_CLIENT_SECRET", "secret")];

fn app_with_github() -> Application {
    app::testing::configure().with_envs(GITHUB_KEYS).create()
}

fn app_with_providers() -> Application {
    app::testing::configure()
        .with_envs(GITHUB_KEYS)
        .with_envs(GOOGLE_KEYS)
        .create()
}

fn app_with_allow_list() -> Application {
    app::testing::configure()
        .with_envs(GITHUB_KEYS)
        .with_env("PANEL_ALLOWED_EMAILS", "owner@example.com, Teammate@example.com")
        .create()
}

async fn sign_in_through(app: &Application, provider: Provider, account: impl Into<social::User>) -> TestResponse {
    let url = format!("/auth/{provider}/callback");
    let _social = social::fake().with(provider, account);

    app.get(&url).await
}

#[laravel::test(app = app_with_github)]
async fn the_login_page_offers_only_the_configured_providers(app: Application) -> laravel::Result<()> {
    User::factory().create().await?;

    app.get("/login")
        .await
        .assert_ok()
        .assert_see("Continuer avec GitHub")
        .assert_dont_see("Continuer avec Google");

    Ok(())
}

#[laravel::test]
async fn the_login_page_works_without_any_provider(app: Application) -> laravel::Result<()> {
    User::factory().create().await?;

    app.get("/login")
        .await
        .assert_ok()
        .assert_see("Se connecter")
        .assert_dont_see("Continuer avec");

    Ok(())
}

#[laravel::test(app = app_with_github)]
async fn the_visitor_is_sent_to_the_provider(app: Application) {
    let social = social::fake().with(Provider::GITHUB, social::User::fake("42"));

    app.get("/auth/github/redirect").await.assert_redirect();

    social.assert_redirected(Provider::GITHUB);
}

#[laravel::test(app = app_with_github)]
async fn a_provider_that_is_not_offered_is_not_found(app: Application) {
    for path in [
        "/auth/google/redirect",
        "/auth/google/callback",
        "/auth/facebook/redirect",
        "/auth/facebook/callback",
    ] {
        app.get(path).await.assert_not_found();
    }
}

#[laravel::test(app = app_with_providers)]
async fn the_first_account_to_sign_in_claims_the_panel(app: Application) -> laravel::Result<()> {
    let account = social::User {
        avatar: Some("https://example.com/avatar.jpg".to_owned()),
        ..social::User::fake("42")
            .name("Noa")
            .verified_email("Noa@Example.com")
            .into()
    };

    let response = sign_in_through(&app, Provider::GITHUB, account).await;

    let user = User::query().first_or_fail().await?;

    response.assert_redirect_to("/").assert_authenticated_as(&user);
    assert_eq!(user.email, "noa@example.com");
    assert_eq!(user.name, "Noa");
    assert_eq!(user.provider.as_deref(), Some("github"));
    assert_eq!(user.provider_id.as_deref(), Some("42"));
    assert_eq!(user.avatar.as_deref(), Some("https://example.com/avatar.jpg"));

    Ok(())
}

#[laravel::test(app = app_with_providers)]
async fn an_unknown_account_is_refused_once_the_panel_is_claimed(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "owner@example.com" }).await?;

    sign_in_through(
        &app,
        Provider::GITHUB,
        social::User::fake("7").verified_email("intruder@example.com"),
    )
    .await
    .assert_redirect_to("/login")
    .assert_invalid_messages(&[(
        "sso",
        "Le compte intruder@example.com n'est pas autorisé à utiliser ce panel.",
    )])
    .assert_guest();

    assert_eq!(User::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = app_with_providers)]
async fn a_known_account_signs_in_again_and_gets_its_profile_refreshed(app: Application) -> laravel::Result<()> {
    let owner = create!(User::factory() { email: "owner@example.com", name: "Ancien nom" }).await?;

    sign_in_through(
        &app,
        Provider::GOOGLE,
        social::User::fake("7")
            .name("Nouveau nom")
            .verified_email("owner@example.com"),
    )
    .await
    .assert_redirect_to("/")
    .assert_authenticated_as(&owner);

    let owner = User::find_or_fail(owner.id).await?;
    assert_eq!(owner.name, "Nouveau nom");
    assert_eq!(owner.provider.as_deref(), Some("google"));
    assert!(owner.password.is_some());
    assert_eq!(User::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = app_with_allow_list)]
async fn the_allow_list_decides_who_gets_in(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "owner@example.com" }).await?;

    sign_in_through(
        &app,
        Provider::GITHUB,
        social::User::fake("7").verified_email("someone@example.com"),
    )
    .await
    .assert_redirect_to("/login")
    .assert_guest();

    sign_in_through(
        &app,
        Provider::GITHUB,
        social::User::fake("8").verified_email("teammate@example.com"),
    )
    .await
    .assert_redirect_to("/")
    .assert_authenticated();

    assert_eq!(User::query().count().await?, 2);

    Ok(())
}

#[laravel::test(app = app_with_providers)]
async fn an_account_without_a_verified_email_is_refused(app: Application) -> laravel::Result<()> {
    for account in [
        social::User::fake("7"),
        social::User::fake("7").unverified_email("owner@example.com"),
    ] {
        sign_in_through(&app, Provider::GOOGLE, account)
            .await
            .assert_redirect_to("/login")
            .assert_invalid_messages(&[(
                "sso",
                "Google n'a fourni aucune adresse e-mail vérifiée pour ce compte.",
            )])
            .assert_guest();
    }

    assert_eq!(User::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = app_with_github)]
async fn a_cancelled_sign_in_returns_to_the_login_page(app: Application) {
    let _social = social::fake().denied(Provider::GITHUB);

    app.get("/auth/github/callback")
        .await
        .assert_redirect_to("/login")
        .assert_invalid_messages(&[("sso", "La connexion avec GitHub a échoué. Réessaie.")]);
}
