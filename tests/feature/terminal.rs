use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::validation::Valid;
use tokio::sync::Notify;
use tokio::sync::mpsc::UnboundedSender;

use app::http::handlers::server_commands::{self, RunCommand};
use app::models::{CommandLog, Server, User};
use app::services::ssh::{CommandResult, ServerConnectionError, ServerConnector};
use app::support::rights::Rights;
use app::testing::fake_ssh;

fn commands_url(server: &Server) -> String {
    format!("/servers/{}/commands", server.id)
}

#[laravel::test]
async fn a_command_streams_its_output_then_a_summary_and_is_recorded(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to(
        "uptime",
        CommandResult {
            duration_ms: 42,
            ..CommandResult::new(" 10:00 up 12 days\n", 0)
        },
    );
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    let response = app
        .post(commands_url(&server))
        .acting_as(&user)
        .json(json!({ "command": "uptime" }))
        .await;

    response
        .assert_ok()
        .assert_header("content-type", "text/plain; charset=utf-8")
        .assert_header("cache-control", "no-cache, no-store")
        .assert_header("x-accel-buffering", "no");

    let text = response.text();
    let (output, summary) = text.split_once('\u{1e}').unwrap();

    assert_eq!(output, " 10:00 up 12 days\n");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(summary)?,
        json!({ "exit_code": 0, "timed_out": false, "duration_ms": 42 })
    );

    let log = CommandLog::query().sole().await?;

    assert_eq!((log.server_id, log.user_id), (server.id, Some(user.id)));
    assert_eq!(log.command, "uptime");
    assert_eq!(log.output.as_deref(), Some(" 10:00 up 12 days\n"));
    assert_eq!(log.duration_ms, Some(42));
    assert!(log.succeeded());

    Ok(())
}

#[laravel::test]
async fn a_command_that_fails_is_recorded_with_its_exit_code(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to("false", CommandResult::new("", 1));
    let server = Server::factory().create().await?;

    let response = app
        .post(commands_url(&server))
        .acting_as(&User::factory().create().await?)
        .json(json!({ "command": "false" }))
        .await;

    assert!(response.text().contains(r#""exit_code":1"#));

    let log = CommandLog::query().sole().await?;

    assert_eq!(log.exit_code, Some(1));
    assert!(!log.succeeded());

    Ok(())
}

#[laravel::test]
async fn a_command_reports_why_the_server_could_not_be_reached(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).fail_on(
        "uptime",
        ServerConnectionError::Failed("Impossible de joindre le serveur.".to_owned()),
    );
    let server = Server::factory().create().await?;

    let response = app
        .post(commands_url(&server))
        .acting_as(&User::factory().create().await?)
        .json(json!({ "command": "uptime" }))
        .await;

    assert_eq!(
        response.text(),
        "\u{1e}{\"error\":\"Impossible de joindre le serveur.\"}"
    );

    let log = CommandLog::query().sole().await?;

    assert_eq!(log.exit_code, None);
    assert_eq!(log.output.as_deref(), Some("Impossible de joindre le serveur."));

    Ok(())
}

#[laravel::test]
async fn the_output_cannot_pass_itself_off_as_the_summary(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to("cat", CommandResult::new("a\u{1e}{\"exit_code\":0}", 1));
    let server = Server::factory().create().await?;

    let text = app
        .post(commands_url(&server))
        .acting_as(&User::factory().create().await?)
        .json(json!({ "command": "cat trap" }))
        .await
        .text();

    assert_eq!(text.matches('\u{1e}').count(), 1);
    assert!(text.starts_with("a{\"exit_code\":0}\u{1e}"));

    Ok(())
}

#[laravel::test]
async fn a_command_is_required_and_bounded(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    for command in [String::new(), "x".repeat(4001)] {
        app.post(commands_url(&server))
            .acting_as(&user)
            .json(json!({ "command": command }))
            .await
            .assert_unprocessable()
            .assert_invalid(&["command"]);
    }

    ssh.assert_nothing_ran();
    assert_eq!(CommandLog::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn guests_cannot_run_a_command(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;

    app.post(commands_url(&server))
        .json(json!({ "command": "uptime" }))
        .await
        .assert_unauthorized();

    ssh.assert_nothing_ran();

    Ok(())
}

#[laravel::test]
async fn the_terminal_adapts_its_shortcuts_to_the_user_of_the_server(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let root = create!(Server::factory() { username: "root" }).await?;
    let deploy = create!(Server::factory() { username: "deploy" }).await?;

    app.get(format!("/servers/{}?tab=command", root.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html(&format!("{}\"", commands_url(&root)))
        .assert_see(&format!("root@{}", root.name))
        .assert_dont_see("sudo -n");

    app.get(format!("/servers/{}?tab=command", deploy.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("sudo -n apt-get update");

    Ok(())
}

/// Prints something, then waits for the test before it ends.
#[derive(Default)]
struct SlowConnector {
    started: Notify,
    may_end: Notify,
}

#[async_trait]
impl ServerConnector for SlowConnector {
    async fn run(
        &self,
        _server: &Server,
        _command: &str,
        output: Option<UnboundedSender<String>>,
        _timeout: Option<Duration>,
    ) -> Result<CommandResult, ServerConnectionError> {
        self.started.notify_one();
        self.may_end.notified().await;

        if let Some(output) = output {
            let _ = output.send("fin\n".to_owned());
        }

        Ok(CommandResult::new("fin\n", 0))
    }
}

#[laravel::test]
async fn a_command_is_recorded_even_when_the_browser_leaves_before_its_end(app: Application) -> laravel::Result<()> {
    let connector = Arc::new(SlowConnector::default());
    app.swap_as(Arc::clone(&connector) as Arc<dyn ServerConnector>);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;
    let input = RunCommand {
        command: "long".to_owned(),
    };

    let rights = Rights::of(&user).await?;
    let response = server_commands::store(server, Authenticated(user), rights, Valid(input))
        .await
        .into_response();
    connector.started.notified().await;
    drop(response);
    tokio::time::sleep(Duration::from_millis(50)).await;
    connector.may_end.notify_one();

    for _ in 0..100 {
        if CommandLog::query().sole().await?.exit_code.is_some() {
            break;
        }

        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let log = CommandLog::query().sole().await?;

    assert_eq!(log.exit_code, Some(0));
    assert_eq!(log.output.as_deref(), Some("fin\n"));

    Ok(())
}
