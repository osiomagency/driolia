use laravel::mail;
use laravel::model::create;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;

use app::mail::password_link::PasswordLink;
use app::models::User;

use crate::users::{has_password, password_token};

const INVALID_LINK: (&str, &str) = ("email", "Ce lien n'est plus valable. Demandes-en un nouveau.");

fn app_with_mail() -> Application {
    app::testing::configure()
        .with_envs([("MAIL_MAILER", "resend"), ("RESEND_API_KEY", "re_test")])
        .create()
}

async fn ask_for_a_link(app: &Application, email: &str) -> TestResponse {
    app.post("/forgot-password")
        .from("/forgot-password")
        .form([("email", email)])
        .await
}

async fn reset(app: &Application, user: &User, token: &str) -> TestResponse {
    app.post("/reset-password")
        .from("/reset-password/token")
        .form([
            ("token", token),
            ("email", user.email.as_str()),
            ("password", "une-nouvelle-phrase"),
            ("password_confirmation", "une-nouvelle-phrase"),
        ])
        .await
}

#[laravel::test(app = app_with_mail)]
async fn the_link_is_sent_in_french_and_opens_the_form(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    create!(User::factory() { email: "noa@example.com" }).await?;

    app.get("/forgot-password")
        .await
        .assert_ok()
        .assert_see("Envoyer le lien");
    ask_for_a_link(&app, "Noa@example.com")
        .await
        .assert_redirect_back_without_errors();

    let sent = mail.sent::<PasswordLink>();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].has_to("noa@example.com"));
    assert_eq!(sent[0].subject(), "Choisis un nouveau mot de passe");
    assert!(sent[0].html().unwrap().contains("Ce lien est valable une heure."));

    app.get(&sent[0].mailable().url)
        .await
        .assert_ok()
        .assert_see("Pour le compte noa@example.com.");

    Ok(())
}

#[laravel::test]
async fn an_unknown_address_gets_the_same_answer_as_a_known_one(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    create!(User::factory() { email: "noa@example.com" }).await?;

    for email in ["noa@example.com", "inconnu@example.com"] {
        ask_for_a_link(&app, email)
            .await
            .assert_redirect_back_without_errors()
            .assert_session_has(
                "status",
                "Si un compte existe avec cette adresse, un lien vient d'être envoyé.",
            );
    }

    mail.assert_sent_times::<PasswordLink>(1);

    Ok(())
}

#[laravel::test]
async fn the_page_explains_the_alternative_when_the_panel_cannot_send_emails(app: Application) {
    app.get("/forgot-password")
        .await
        .assert_ok()
        .assert_see("laravel panel:user")
        .assert_dont_see("Envoyer le lien");
}

#[laravel::test]
async fn a_valid_link_changes_the_password_once(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let token = password_token(&app, &user).await?;

    reset(&app, &user, &token)
        .await
        .assert_redirect_to("/login")
        .assert_session_has("status", "Mot de passe enregistré, tu peux te connecter.");
    assert!(has_password(&user, "une-nouvelle-phrase").await?);

    reset(&app, &user, &token)
        .await
        .assert_invalid_messages(&[INVALID_LINK]);

    Ok(())
}

#[laravel::test]
async fn a_link_expires_after_an_hour(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let token = password_token(&app, &user).await?;

    app.travel(61.minutes());

    reset(&app, &user, &token)
        .await
        .assert_invalid_messages(&[INVALID_LINK]);
    assert!(has_password(&user, "password").await?);

    Ok(())
}

#[laravel::test]
async fn a_link_only_works_for_its_own_account(app: Application) -> laravel::Result<()> {
    let token = password_token(&app, &User::factory().create().await?).await?;
    let victim = User::factory().create().await?;

    reset(&app, &victim, &token)
        .await
        .assert_invalid_messages(&[INVALID_LINK]);
    assert!(has_password(&victim, "password").await?);

    Ok(())
}
