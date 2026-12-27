use laravel::db;
use laravel::http::client;
use laravel::model::create;
use laravel::testing::prelude::*;

use app::http::handlers::channels;
use app::models::{ChannelSettings, ChannelType, NotificationChannel, User};

const WEBHOOK: &str = "https://discord.com/api/webhooks/1/s3cret";

fn form<'a>(kind: &'a str, target: &'a str, token: &'a str) -> [(&'static str, &'a str); 5] {
    [
        ("name", "Équipe"),
        ("type", kind),
        ("target", target),
        ("token", token),
        ("minimum_severity", "warning"),
    ]
}

#[laravel::test]
async fn guests_cannot_see_the_channels(app: Application) -> laravel::Result<()> {
    app.get("/channels").await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn adding_a_channel_encrypts_its_secrets_and_never_shows_them(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.post("/channels")
        .acting_as(&user)
        .form(form("discord", WEBHOOK, ""))
        .await
        .assert_redirect_to_route(channels::index, ())
        .assert_session_has(
            "status",
            "Canal « Équipe » ajouté. Envoie un test pour vérifier qu'il fonctionne.",
        );

    let channel = NotificationChannel::query().sole().await?;
    assert_eq!(
        (channel.settings.target.as_str(), &channel.settings.token),
        (WEBHOOK, &None)
    );
    let stored: Option<String> = db::table("notification_channels").value("settings").await?;
    assert!(!stored.expect("the settings should be stored").contains("s3cret"));
    app.get("/channels")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Discord, discord.com")
        .assert_see("À partir de : avertissement")
        .assert_dont_see("s3cret");

    Ok(())
}

#[laravel::test]
async fn each_type_checks_what_it_needs(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let cases = [
        (
            "email",
            "pas-une-adresse",
            "",
            "target",
            "Cette adresse e-mail n'est pas valide.",
        ),
        (
            "slack",
            "http://hooks.slack.com/x",
            "",
            "target",
            "L'URL doit commencer par https://.",
        ),
        (
            "ntfy",
            "ftp://ntfy.sh/x",
            "",
            "target",
            "L'URL doit commencer par https://.",
        ),
        ("webhook", "", "", "target", "Indique où envoyer les alertes."),
        (
            "telegram",
            "-100123",
            "",
            "token",
            "Telegram a besoin du jeton de ton bot, donné par @BotFather.",
        ),
        (
            "telegram",
            "-100123",
            "42",
            "token",
            "Le jeton du bot est de la forme 123456:ABC-DEF.",
        ),
        (
            "telegram",
            "https://t.me/x",
            "42:AbC",
            "target",
            "Le chat_id est un nombre, ou @nom pour un canal public.",
        ),
        ("pigeon", "x", "", "type", "Choisis un type de canal."),
    ];

    for (kind, target, token, field, message) in cases {
        app.post("/channels")
            .acting_as(&user)
            .form(form(kind, target, token))
            .await
            .assert_invalid_messages(&[(field, message)]);
    }

    app.assert_database_count("notification_channels", 0).await;

    Ok(())
}

#[laravel::test]
async fn every_type_can_be_added(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let cases = [
        ("email", "ops@example.com", ""),
        ("discord", WEBHOOK, ""),
        ("slack", "https://hooks.slack.com/x", ""),
        ("telegram", "@alertes", "42:AbC-d_e"),
        ("ntfy", "http://ntfy.local/x", "tk_1"),
        ("webhook", "https://example.com/hook", ""),
    ];

    for (kind, target, token) in cases {
        app.post("/channels")
            .acting_as(&user)
            .form(form(kind, target, token))
            .await
            .assert_redirect_to_route(channels::index, ());
    }

    app.assert_database_count("notification_channels", 6).await;

    Ok(())
}

#[laravel::test]
async fn each_type_only_shows_the_fields_it_needs(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    let page = app.get("/channels").acting_as(&user).await;

    page.assert_see_html(r#"id="target-email""#)
        .assert_see_html(r#"data-when="email" aria-label="E-mail">"#)
        .assert_see_html(r#"data-when="telegram" aria-label="Telegram" hidden disabled>"#);

    for (kind, has_token) in [
        ("email", false),
        ("discord", false),
        ("slack", false),
        ("telegram", true),
        ("ntfy", true),
        ("webhook", true),
    ] {
        let token = format!(r#"id="token-{kind}""#);

        if has_token {
            page.assert_see_html(&token);
        } else {
            page.assert_dont_see_html(&token);
        }
    }

    Ok(())
}

#[laravel::test]
async fn a_rejected_form_comes_back_with_the_fields_of_its_type(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.post("/channels")
        .from("/channels")
        .acting_as(&user)
        .form(form("ntfy", "ftp://ntfy.sh/x", ""))
        .follow_redirects()
        .await
        .assert_see_html(r#"data-when="ntfy" aria-label="ntfy">"#)
        .assert_see_html(r#"data-when="email" aria-label="E-mail" hidden disabled>"#)
        .assert_see_html(r#"id="target-ntfy-help""#)
        .assert_dont_see_html(r#"id="target-email-help""#);

    Ok(())
}

#[laravel::test]
async fn a_token_the_type_does_not_use_is_not_kept(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.post("/channels")
        .acting_as(&user)
        .form(form("email", "ops@example.com", "s3cret"))
        .await
        .assert_redirect_to_route(channels::index, ());

    assert_eq!(NotificationChannel::query().sole().await?.settings.token, None);

    Ok(())
}

#[laravel::test]
async fn a_rejected_form_does_not_repeat_the_token(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.post("/channels")
        .from("/channels")
        .acting_as(&user)
        .form(form("telegram", "https://t.me/x", "42:s3cret"))
        .follow_redirects()
        .await
        .assert_see("Le chat_id est un nombre, ou @nom pour un canal public.")
        .assert_dont_see("s3cret");

    Ok(())
}

#[laravel::test]
async fn a_rejected_token_is_not_kept_in_the_session(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.post("/channels")
        .from("/channels")
        .acting_as(&user)
        .form(form("telegram", "https://t.me/x", "42:s3cret"))
        .await
        .assert_session_has_input("name", "Équipe")
        .assert_session_missing_input("token");

    Ok(())
}

#[laravel::test]
async fn a_test_reports_whether_the_message_went_through(app: Application) -> laravel::Result<()> {
    let http = client::fake().with("*", client::sequence().push(200).push(404));
    let channel = NotificationChannel::factory().create().await?;
    let user = User::factory().create().await?;
    let url = format!("/channels/{}/test", channel.id);

    app.post(&url)
        .from("/channels")
        .acting_as(&user)
        .await
        .assert_redirect_to("/channels")
        .assert_session_has("status", "Test envoyé à « Équipe ».");
    app.post(&url)
        .from("/channels")
        .acting_as(&user)
        .await
        .assert_invalid_messages(&[("connection", "« Équipe » : La destination a répondu 404.")]);

    assert_eq!(http.sent().len(), 2);
    app.get("/channels")
        .acting_as(&user)
        .await
        .assert_see("Dernier envoi en échec : La destination a répondu 404.");

    Ok(())
}

#[laravel::test]
async fn a_channel_can_be_paused_resumed_and_deleted(app: Application) -> laravel::Result<()> {
    let mut channel = NotificationChannel::factory().create().await?;
    let user = User::factory().create().await?;
    let url = format!("/channels/{}", channel.id);

    for (value, is_enabled, status) in [
        ("0", false, "Canal « Équipe » désactivé."),
        ("1", true, "Canal « Équipe » activé."),
    ] {
        app.put(&url)
            .from("/channels")
            .acting_as(&user)
            .form([("is_enabled", value)])
            .await
            .assert_redirect_to("/channels")
            .assert_session_has("status", status);
        channel.refresh().await?;
        assert_eq!(channel.is_enabled, is_enabled);
    }

    app.delete(&url)
        .from("/channels")
        .acting_as(&user)
        .await
        .assert_redirect_to("/channels")
        .assert_session_has("status", "Canal « Équipe » supprimé.");
    app.assert_model_missing(&channel).await;

    Ok(())
}

#[laravel::test]
async fn the_page_warns_when_the_panel_cannot_send_emails(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let warning = "Le panel n'envoie pas encore d'e-mails";

    app.get("/channels")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see(warning);

    let settings = ChannelSettings {
        target: "ops@example.com".into(),
        token: None,
    };
    create!(NotificationChannel::factory() { kind: ChannelType::Email, settings }).await?;

    app.get("/channels").acting_as(&user).await.assert_see(warning);

    Ok(())
}
