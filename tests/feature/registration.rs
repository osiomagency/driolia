use laravel::testing::TestResponse;
use laravel::testing::prelude::*;

use app::models::User;

use crate::users::has_password;

const INPUT: [(&str, &str); 4] = [
    ("name", "Noa"),
    ("email", "Noa@Example.com"),
    ("password", "une-longue-phrase"),
    ("password_confirmation", "une-longue-phrase"),
];

fn app_with_allow_list() -> Application {
    app::testing::configure()
        .with_env("PANEL_ALLOWED_EMAILS", "autre@example.com")
        .create()
}

async fn register(app: &Application, input: [(&str, &str); 4]) -> TestResponse {
    app.post("/register").from("/register").form(input).await
}

#[laravel::test]
async fn a_new_panel_starts_with_the_creation_of_its_first_account(app: Application) {
    app.get("/login").await.assert_redirect_to("/register");
    app.get("/register").await.assert_ok().assert_see("Crée ton compte");
}

#[laravel::test]
async fn the_first_account_is_created_and_signed_in(app: Application) -> laravel::Result<()> {
    let response = register(&app, INPUT).await;

    let user = User::query().first_or_fail().await?;

    response
        .assert_redirect_to("/")
        .assert_session_has("status", "Bienvenue Noa, le panel est à toi.")
        .assert_authenticated_as(&user);
    assert_eq!(user.email, "noa@example.com");
    assert!(has_password(&user, "une-longue-phrase").await?);

    Ok(())
}

#[laravel::test]
async fn registration_closes_once_the_panel_has_an_owner(app: Application) -> laravel::Result<()> {
    User::factory().create().await?;

    app.get("/register").await.assert_redirect_to("/login");
    register(&app, INPUT)
        .await
        .assert_redirect_to("/login")
        .assert_invalid_messages(&[(
            "sso",
            "Ce panel a déjà un propriétaire. Demande-lui de te créer un compte.",
        )])
        .assert_guest();

    assert_eq!(User::query().count().await?, 1);

    Ok(())
}

#[laravel::test]
async fn two_people_registering_at_the_same_moment_cannot_both_own_the_panel(app: Application) -> laravel::Result<()> {
    let mut rival = INPUT;
    rival[1].1 = "rival@example.com";

    tokio::join!(register(&app, INPUT), register(&app, rival));

    assert_eq!(User::query().count().await?, 1);

    Ok(())
}

#[laravel::test]
async fn an_account_nobody_can_use_does_not_own_the_panel(app: Application) -> laravel::Result<()> {
    User::factory().invited().create().await?;

    register(&app, INPUT)
        .await
        .assert_redirect_to("/")
        .assert_authenticated();

    Ok(())
}

#[laravel::test]
async fn registration_rejects_a_short_password_and_a_wrong_confirmation(app: Application) -> laravel::Result<()> {
    let mut short = INPUT;
    short[2].1 = "onze-lettre";
    short[3].1 = "onze-lettre";
    let mut unconfirmed = INPUT;
    unconfirmed[3].1 = "autre-chose-ici";

    register(&app, short)
        .await
        .assert_redirect_back_with_errors(&["password"])
        .assert_invalid_messages(&[("password", "Le mot de passe doit contenir au moins 12 caractères.")]);
    register(&app, unconfirmed)
        .await
        .assert_invalid_messages(&[("password", "Les deux mots de passe ne sont pas identiques.")]);

    assert_eq!(User::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = app_with_allow_list)]
async fn registration_follows_the_allow_list(app: Application) -> laravel::Result<()> {
    register(&app, INPUT)
        .await
        .assert_invalid_messages(&[("email", "Cette adresse n'est pas dans la liste PANEL_ALLOWED_EMAILS.")]);

    assert_eq!(User::query().count().await?, 0);

    Ok(())
}
