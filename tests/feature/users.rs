use std::cell::RefCell;

use laravel::hash;
use laravel::mail;
use laravel::model::create;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;

use app::models::User;

const PASSWORD_QUESTION: &str = "Nouveau mot de passe (12 caractères au moins)";

fn app_with_mail() -> Application {
    app::testing::configure()
        .with_envs([("MAIL_MAILER", "resend"), ("RESEND_API_KEY", "re_test")])
        .create()
}

/// Whether the account now has this password.
pub async fn has_password(user: &User, password: &str) -> laravel::Result<bool> {
    let user = User::find_or_fail(user.id).await?;

    Ok(hash::check(password, user.password.as_ref().unwrap()).await)
}

/// The token of the link that the panel shows for an account.
pub async fn password_token(app: &Application, user: &User) -> laravel::Result<String> {
    let response = app
        .post(format!("/users/{}/link", user.id))
        .acting_as(&User::factory().create().await?)
        .await;
    let link = shown_link(&response);

    Ok(token_of(&link).to_owned())
}

fn shown_link(response: &TestResponse) -> String {
    let shown = RefCell::new(String::new());

    response.assert_session_where("password_link", |link: String| {
        shown.replace(link);
        true
    });

    shown.into_inner()
}

fn token_of(link: &str) -> &str {
    let path = link.split('?').next().unwrap();

    path.rsplit('/').next().unwrap()
}

#[laravel::test]
async fn guests_cannot_add_an_account(app: Application) -> laravel::Result<()> {
    app.post("/users")
        .form([("name", "Intrus"), ("email", "intrus@example.com")])
        .await
        .assert_redirect_to("/login");

    assert_eq!(User::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = app_with_mail)]
async fn adding_a_person_gives_a_link_that_lets_them_in(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let admin = User::factory().create().await?;

    let response = app
        .post("/users")
        .acting_as(&admin)
        .form([("name", "Camille"), ("email", "Camille@Example.com"), ("role_id", "2")])
        .await;
    response
        .assert_redirect_to("/users")
        .assert_session_has("status", "Le compte de Camille est créé.");
    let link = shown_link(&response);

    app.get("/users")
        .acting_as(&admin)
        .with_cookies_from(&response)
        .await
        .assert_ok()
        .assert_see("Camille")
        .assert_see("mot de passe à choisir")
        .assert_see(&link);
    mail.assert_nothing_sent();

    app.get(&link).await.assert_ok().assert_see("camille@example.com");
    app.post("/reset-password")
        .form([
            ("token", token_of(&link)),
            ("email", "camille@example.com"),
            ("password", "une-longue-phrase"),
            ("password_confirmation", "une-longue-phrase"),
        ])
        .await
        .assert_redirect_to("/login");

    let camille = User::first_where(User::email.eq("camille@example.com")).await?.unwrap();
    app.post("/login")
        .form([("email", "camille@example.com"), ("password", "une-longue-phrase")])
        .await
        .assert_authenticated_as(&camille);

    Ok(())
}

#[laravel::test]
async fn an_address_that_already_has_an_account_is_refused(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { email: "noa@example.com" }).await?;

    app.post("/users")
        .acting_as(&user)
        .form([("name", "Double"), ("email", "noa@example.com"), ("role_id", "2")])
        .await
        .assert_invalid_messages(&[("email", "Un compte existe déjà avec cette adresse.")]);

    assert_eq!(User::query().count().await?, 1);

    Ok(())
}

#[laravel::test]
async fn a_locked_out_person_gets_a_new_link(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let locked = create!(User::factory() { name: "Camille" }).await?;
    let url = format!("/users/{}/link", locked.id);

    app.post(&url)
        .acting_as(&admin)
        .await
        .assert_redirect_to("/users")
        .assert_session_has("status", "Nouveau lien pour Camille.")
        .assert_session_present("password_link");

    app.post(&url)
        .acting_as(&admin)
        .await
        .assert_session_missing("password_link")
        .assert_invalid_messages(&[("connection", "Un lien vient déjà d'être créé pour Camille.")]);

    app.travel(61.seconds());
    app.post(&url)
        .acting_as(&admin)
        .await
        .assert_session_present("password_link");

    Ok(())
}

#[laravel::test]
async fn a_deleted_account_loses_its_access_at_once(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let removed = create!(User::factory() { email: "camille@example.com" }).await?;
    let session = app
        .post("/login")
        .form([("email", "camille@example.com"), ("password", "password")])
        .await;
    app.get("/account").with_cookies_from(&session).await.assert_ok();

    app.delete(format!("/users/{}", removed.id))
        .acting_as(&admin)
        .await
        .assert_redirect();

    assert!(User::find(removed.id).await?.is_none());
    app.get("/account")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn nobody_can_delete_their_own_account(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.delete(format!("/users/{}", user.id))
        .acting_as(&user)
        .await
        .assert_forbidden();

    assert!(User::find(user.id).await?.is_some());

    Ok(())
}

#[laravel::test]
async fn the_command_creates_an_account(app: Application) -> laravel::Result<()> {
    app.command("panel:user Noa@Example.com")
        .expects_question("Nom affiché", "Noa")
        .expects_password(PASSWORD_QUESTION, "une-longue-phrase")
        .await
        .assert_successful()
        .assert_error_output_contains("Compte noa@example.com créé.");

    let user = User::query().first_or_fail().await?;

    assert_eq!((user.email.as_str(), user.name.as_str()), ("noa@example.com", "Noa"));
    assert!(has_password(&user, "une-longue-phrase").await?);

    Ok(())
}

#[laravel::test]
async fn the_command_gives_an_existing_account_a_new_password(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { email: "noa@example.com" }).await?;

    app.command("panel:user noa@example.com")
        .expects_password(PASSWORD_QUESTION, "une-longue-phrase")
        .await
        .assert_successful()
        .assert_error_output_contains("Compte noa@example.com mis à jour.");

    assert!(has_password(&user, "une-longue-phrase").await?);

    Ok(())
}

#[laravel::test]
async fn the_command_refuses_a_short_password_and_changes_nothing(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { email: "noa@example.com" }).await?;

    app.command("panel:user noa@example.com")
        .expects_password(PASSWORD_QUESTION, "court")
        .await
        .assert_failed()
        .assert_error_output_contains("Le mot de passe doit contenir au moins 12 caractères.");

    assert!(has_password(&user, "password").await?);

    Ok(())
}
