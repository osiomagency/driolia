use laravel::http::client::{self, Request};
use laravel::mail;
use laravel::model::create;
use laravel::testing::prelude::*;

use app::mail::alert::AlertMail;
use app::models::{ChannelSettings, ChannelType, NotificationChannel, Problem, ProblemState, Server, Severity};
use app::monitoring::problem_notifier;

fn settings(target: &str, token: Option<&str>) -> ChannelSettings {
    ChannelSettings {
        target: target.to_owned(),
        token: token.map(str::to_owned),
    }
}

async fn channel(kind: ChannelType, target: &str, token: Option<&str>) -> laravel::Result<NotificationChannel> {
    create!(NotificationChannel::factory() { kind, settings: settings(target, token) }).await
}

/// The root disk of "web-1" is full.
async fn problem(detail: &str) -> laravel::Result<Problem> {
    let server = create!(Server::factory() { name: "web-1" }).await?;

    create!(Problem::factory() {
        server: &server,
        name: "Disque plein",
        metric_key: "disk.used_percent[/]",
        severity: Severity::Critical,
        value: 95.0,
        detail,
    })
    .await
}

/// The only request sent when a problem with this detail opens.
async fn request_sent_for(detail: &str) -> laravel::Result<Request> {
    let http = client::fake();

    assert!(problem_notifier::opened(&problem(detail).await?).await?);

    let [request] = http.sent().try_into().expect("one request should be sent");

    Ok(request)
}

#[laravel::test]
async fn an_email_says_what_happened_and_links_to_the_server(_app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    channel(ChannelType::Email, "ops@example.com", None).await?;
    let problem = problem("Rempli à 95 %, il reste <1 Go.").await?;

    assert!(problem_notifier::opened(&problem).await?);

    let link = format!("/servers/{}", problem.server_id.unwrap());
    mail.assert_sent_where::<AlertMail>(|sent| {
        let html = sent.html().unwrap_or_default();

        sent.has_to("ops@example.com")
            && sent.subject() == "Critique : Disque plein (/) sur web-1"
            && html.contains("Rempli à 95 %, il reste &lt;1 Go.")
            && html.contains(&link)
    });

    Ok(())
}

#[laravel::test]
async fn a_line_break_in_a_name_does_not_reach_the_subject(_app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    channel(ChannelType::Email, "ops@example.com", None).await?;
    let server = create!(Server::factory() { name: "web-1" }).await?;
    let problem =
        create!(Problem::factory() { server: &server, metric_key: "disk.used_percent[/a\r\nBcc: x@y.z]" }).await?;

    assert!(problem_notifier::opened(&problem).await?);

    mail.assert_sent_where::<AlertMail>(|sent| {
        sent.subject() == "Avertissement : Processeur chargé (/a Bcc: x@y.z) sur web-1"
    });

    Ok(())
}

#[laravel::test]
async fn a_discord_message_cannot_mention_anyone_nor_hold_markup(_app: Application) -> laravel::Result<()> {
    channel(ChannelType::Discord, "https://discord.com/api/webhooks/1/secret", None).await?;

    let request = request_sent_for("<@1> [ici](https://evil.example)").await?;
    let data = request.data();

    assert_eq!(request.url(), "https://discord.com/api/webhooks/1/secret");
    assert_eq!(data["embeds"][0]["title"], "Critique : Disque plein (/) sur web-1");
    assert_eq!(
        data["embeds"][0]["description"],
        r"\<@1\> \[ici\](https://evil.example)"
    );
    assert_eq!(data["allowed_mentions"], json!({ "parse": [] }));

    Ok(())
}

#[laravel::test]
async fn a_long_discord_message_fits_even_once_escaped(_app: Application) -> laravel::Result<()> {
    channel(ChannelType::Discord, "https://discord.com/api/webhooks/1/secret", None).await?;

    let request = request_sent_for(&"_".repeat(5_000)).await?;
    let description = request.data()["embeds"][0]["description"].as_str().unwrap().to_owned();

    assert_eq!(description.chars().count(), 2_001);

    Ok(())
}

#[laravel::test]
async fn a_slack_message_escapes_what_would_be_markup(_app: Application) -> laravel::Result<()> {
    channel(ChannelType::Slack, "https://hooks.slack.com/services/T/B/x", None).await?;

    let request = request_sent_for("<!channel> & *co*").await?;
    let data = request.data();

    assert!(data["text"].as_str().unwrap().contains("&lt;!channel&gt; &amp; *co*"));
    assert_eq!(
        data["blocks"][1]["text"],
        json!({ "type": "plain_text", "text": "<!channel> & *co*", "emoji": false })
    );

    Ok(())
}

#[laravel::test]
async fn a_telegram_message_goes_through_the_bot_and_mentions_nobody(_app: Application) -> laravel::Result<()> {
    channel(ChannelType::Telegram, "-1001234", Some("42:AbC")).await?;

    let request = request_sent_for("Prévenir @admin").await?;
    let data = request.data();

    assert_eq!(request.url(), "https://api.telegram.org/bot42:AbC/sendMessage");
    assert_eq!(data["chat_id"], "-1001234");
    assert_eq!(data["parse_mode"], json!(null));
    assert!(!data["text"].as_str().unwrap().contains("@admin"));

    Ok(())
}

#[laravel::test]
async fn an_ntfy_message_carries_its_topic_and_priority(_app: Application) -> laravel::Result<()> {
    channel(ChannelType::Ntfy, "https://ntfy.sh/mes-alertes", Some("tk_1")).await?;

    let request = request_sent_for("Rempli à 95 %.").await?;

    assert_eq!(request.url(), "https://ntfy.sh/");
    assert_eq!(request.data()["topic"], "mes-alertes");
    assert_eq!(request.data()["priority"], 5);
    assert!(request.has_header("authorization", "Bearer tk_1"));

    Ok(())
}

#[laravel::test]
async fn a_webhook_receives_the_alert_as_data(_app: Application) -> laravel::Result<()> {
    channel(ChannelType::Webhook, "https://hooks.example.com/alerts", None).await?;

    let request = request_sent_for("Rempli à 95 %.").await?;
    let data = request.data();

    assert_eq!(data["event"], "problem.opened");
    assert_eq!(data["severity"], "critical");
    assert_eq!(data["source"], "web-1");
    assert_eq!(data["metric"], "disk.used_percent[/]");
    assert_eq!(data["value"], 95.0);
    assert_eq!(data["title"], "Critique : Disque plein (/) sur web-1");
    assert!(request.header("authorization").is_none());

    Ok(())
}

#[laravel::test]
async fn a_resolution_says_how_long_the_problem_lasted(_app: Application) -> laravel::Result<()> {
    let http = client::fake();
    channel(ChannelType::Webhook, "https://hooks.example.com/alerts", None).await?;
    let server = create!(Server::factory() { name: "web-1" }).await?;
    let problem = create!(Problem::factory().resolved() { server: &server }).await?;
    assert_eq!(problem.state, ProblemState::Resolved);

    problem_notifier::resolved(&problem).await?;

    let data = http.sent()[0].data();
    assert_eq!(data["event"], "problem.resolved");
    assert_eq!(data["title"], "Résolu : Processeur chargé sur web-1");
    assert_eq!(data["body"], "Revenu à la normale après 5 min.");

    Ok(())
}

#[laravel::test]
async fn channels_only_receive_what_is_serious_enough_for_them(_app: Application) -> laravel::Result<()> {
    let http = client::fake();
    create!([
        NotificationChannel::factory() { minimum_severity: Severity::Critical },
        NotificationChannel::factory() { is_enabled: false },
    ])
    .await?;
    let server = Server::factory().create().await?;
    let warning = create!(Problem::factory() { server: &server, severity: Severity::Warning }).await?;

    assert!(!problem_notifier::opened(&warning).await?);

    http.assert_nothing_sent();

    Ok(())
}

#[laravel::test]
async fn one_failing_channel_does_not_stop_the_others(_app: Application) -> laravel::Result<()> {
    let _http = client::fake().with("down.example.com/*", 503);
    let mut down = channel(ChannelType::Webhook, "https://down.example.com/x", None).await?;
    let mut working = channel(ChannelType::Webhook, "https://hooks.example.com/x", None).await?;

    assert!(problem_notifier::opened(&problem("Rempli à 95 %.").await?).await?);

    down.refresh().await?;
    working.refresh().await?;
    assert_eq!(down.last_error.as_deref(), Some("La destination a répondu 503."));
    assert!(down.last_sent_at.is_none());
    assert!(working.last_error.is_none());
    assert!(working.last_sent_at.is_some());

    Ok(())
}

#[laravel::test]
async fn a_connection_error_is_reported_without_the_secrets_of_the_channel(_app: Application) -> laravel::Result<()> {
    let _http = client::fake().with("*", client::failed_connection());
    let mut telegram = channel(ChannelType::Telegram, "-1001234", Some("42:AbC")).await?;
    let mut discord = channel(ChannelType::Discord, "https://discord.com/api/webhooks/1/s3cret", None).await?;

    assert!(!problem_notifier::opened(&problem("Rempli à 95 %.").await?).await?);

    telegram.refresh().await?;
    discord.refresh().await?;
    let errors = [telegram.last_error.unwrap(), discord.last_error.unwrap()];
    assert!(errors.iter().all(|error| error.contains("injoignable")), "{errors:?}");
    assert!(
        !errors[0].contains("42:AbC") && !errors[1].contains("s3cret"),
        "{errors:?}"
    );

    Ok(())
}
