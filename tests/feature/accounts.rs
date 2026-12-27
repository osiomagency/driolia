use laravel::model::create;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;

use app::models::User;

use crate::users::has_password;

async fn sign_in(app: &Application) -> TestResponse {
    app.post("/login")
        .form([("email", "noa@example.com"), ("password", "password")])
        .await
}

#[laravel::test]
async fn guests_cannot_see_an_account(app: Application) {
    app.get("/account").await.assert_redirect_to("/login");
}

#[laravel::test]
async fn changing_the_name_does_not_ask_for_the_password(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { email: "noa@example.com" }).await?;

    app.put("/account")
        .from("/account")
        .acting_as(&user)
        .form([("name", "Noa"), ("email", "noa@example.com"), ("profile_password", "")])
        .await
        .assert_redirect_back_without_errors()
        .assert_session_has("status", "Profil enregistré.");

    assert_eq!(User::find_or_fail(user.id).await?.name, "Noa");

    Ok(())
}

#[laravel::test]
async fn changing_the_email_asks_for_the_password(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { email: "noa@example.com" }).await?;
    let update = async |password: &str| {
        app.put("/account")
            .from("/account")
            .acting_as(&user)
            .form([
                ("name", "Noa"),
                ("email", "nouveau@example.com"),
                ("profile_password", password),
            ])
            .follow_redirects()
            .await
    };

    update("")
        .await
        .assert_see("Confirme ton mot de passe pour changer d'adresse.");
    update("mauvais").await.assert_see("Mot de passe incorrect.");
    assert_eq!(User::find_or_fail(user.id).await?.email, "noa@example.com");

    update("password").await.assert_see("Profil enregistré.");
    assert_eq!(User::find_or_fail(user.id).await?.email, "nouveau@example.com");

    Ok(())
}

#[laravel::test]
async fn an_email_used_by_another_account_is_refused(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "pris@example.com" }).await?;
    let user = User::factory().create().await?;

    app.put("/account")
        .from("/account")
        .acting_as(&user)
        .form([
            ("name", "Noa"),
            ("email", "pris@example.com"),
            ("profile_password", "password"),
        ])
        .follow_redirects()
        .await
        .assert_see("Un autre compte utilise déjà cette adresse.");

    Ok(())
}

#[laravel::test]
async fn changing_the_password_asks_for_the_current_one(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let update = async |current_password: &str| {
        app.put("/account/password")
            .from("/account/sign-in")
            .acting_as(&user)
            .form([
                ("current_password", current_password),
                ("password", "une-nouvelle-phrase"),
                ("password_confirmation", "une-nouvelle-phrase"),
            ])
            .follow_redirects()
            .await
    };

    update("").await.assert_see("Indique ton mot de passe actuel.");
    update("mauvais").await.assert_see("Mot de passe actuel incorrect.");
    assert!(has_password(&user, "password").await?);

    update("password")
        .await
        .assert_ok()
        .assert_see("Mot de passe changé. Les autres appareils sont déconnectés.");
    assert!(has_password(&user, "une-nouvelle-phrase").await?);

    Ok(())
}

#[laravel::test]
async fn changing_the_password_signs_the_other_devices_out(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    let laptop = sign_in(&app).await;
    let phone = sign_in(&app).await;
    app.get("/account").with_cookies_from(&phone).await.assert_ok();

    let laptop = app
        .put("/account/password")
        .with_cookies_from(&laptop)
        .form([
            ("current_password", "password"),
            ("password", "une-nouvelle-phrase"),
            ("password_confirmation", "une-nouvelle-phrase"),
        ])
        .await;

    app.get("/account").with_cookies_from(&laptop).await.assert_ok();
    app.get("/account")
        .with_cookies_from(&phone)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn an_sso_account_can_choose_a_first_password(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory().invited() { provider: "github", provider_id: "42" }).await?;

    app.get("/account/sign-in")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see("Mot de passe actuel");
    app.put("/account/password")
        .from("/account/sign-in")
        .acting_as(&user)
        .form([
            ("password", "une-nouvelle-phrase"),
            ("password_confirmation", "une-nouvelle-phrase"),
        ])
        .await
        .assert_redirect_back_without_errors();

    assert!(has_password(&user, "une-nouvelle-phrase").await?);

    Ok(())
}
