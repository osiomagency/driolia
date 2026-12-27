use laravel::auth::PersonalAccessToken;
use laravel::model::{create, update};
use laravel::testing::prelude::*;

use app::models::{
    AgentJob, AgentJobOutput, AgentJobState, Connection, MetricSample, Problem, Resolution, ScheduledCommand, Server,
    ServerAgent, ServerStatus, User,
};
use app::services::agent::keys;
use app::testing::fake_ssh;

const PROBE_OUTPUT: &str = include_str!("../fixtures/probe-output.txt");
const INVENTORY_OUTPUT: &str = include_str!("../fixtures/inventory-output.txt");

/// A server whose agent gave news just now, with the key of that agent.
async fn connected(server: Server) -> laravel::Result<(Server, ServerAgent, String)> {
    let mut agent = create!(ServerAgent::factory() { server_id: server.id }).await?;
    let (key, key_hash) = keys::generate(agent.id);
    update!(agent { key_hash }).await?;

    Ok((server, agent, key))
}

async fn waiting_job(server: &Server, command: &str) -> laravel::Result<AgentJob> {
    create!(AgentJob {
        server_id: server.id,
        command,
        is_long: false,
        timeout_seconds: 20,
        expires_at: laravel::now().timestamp() + 30.seconds(),
    })
    .await
}

#[laravel::test]
async fn a_wrong_key_is_refused_without_saying_whether_the_agent_exists(app: Application) -> laravel::Result<()> {
    let (server, agent, key) = connected(Server::factory().by_agent().create().await?).await?;
    waiting_job(&server, "id").await?;
    let last = if key.ends_with('a') { 'b' } else { 'a' };
    let almost = format!("{}{last}", &key[..key.len() - 1]);
    let elsewhere = key.replacen(&format!("-{}-", agent.id), &format!("-{}-", agent.id + 1000), 1);
    let mut answers = Vec::new();

    for key in [
        almost.as_str(),
        &elsewhere,
        "nonsense",
        "driolia-agent--",
        agent.key_hash.as_deref().unwrap_or_default(),
    ] {
        let response = app.post("/agent/jobs").token(key).await;
        response.assert_unauthorized();
        answers.push(response.text());
    }
    let response = app.post("/agent/jobs").await;
    response.assert_unauthorized();
    answers.push(response.text());
    answers.dedup();
    assert_eq!(answers.len(), 1);

    for path in ["/agent/sessions", "/agent/jobs/1?position=0", "/agent/reports/metrics"] {
        app.post(path).token("nonsense").await.assert_unauthorized();
    }
    app.get("/agent/sessions").token("nonsense").await.assert_unauthorized();
    assert_eq!(AgentJob::query().sole().await?.state, AgentJobState::Waiting);

    Ok(())
}

#[laravel::test]
async fn a_revoked_key_opens_nothing_and_forgets_what_was_waiting(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let (server, _, key) = connected(Server::factory().by_agent().create().await?).await?;
    waiting_job(&server, "id").await?;

    app.delete(format!("/servers/{}/agent", server.id))
        .acting_as(&user)
        .await
        .assert_valid(&[]);

    app.post("/agent/jobs").token(&key).await.assert_unauthorized();
    assert_eq!(AgentJob::query().count().await?, 0);

    app.command("servers:check").await;
    let server = server.fresh().await?.unwrap();
    assert_eq!(server.status, ServerStatus::Offline);
    assert!(server.last_error.unwrap().contains("est révoquée"));

    Ok(())
}

#[laravel::test]
async fn a_command_is_given_once_and_only_to_its_server(app: Application) -> laravel::Result<()> {
    let (server, _, key) = connected(Server::factory().by_agent().create().await?).await?;
    let (_, _, other_key) = connected(Server::factory().by_agent().create().await?).await?;
    let job = waiting_job(&server, "echo 1\necho 2").await?;
    let url = format!("/agent/jobs/{}", job.id);

    // Not started yet, so nobody has anything to say about it.
    app.post(format!("{url}?position=0&done=1"))
        .token(&key)
        .await
        .assert_status(410);

    let response = app.post("/agent/jobs").token(&key).await;
    response.assert_ok();
    assert_eq!(response.text(), format!("job {} 20\necho 1\necho 2", job.id));
    assert_eq!(job.fresh().await?.unwrap().state, AgentJobState::Running);

    // The agent of another server can neither read nor falsify it.
    app.post(format!("{url}?position=0&done=1&exit_code=0"))
        .token(&other_key)
        .body("forged")
        .await
        .assert_status(410);
    assert_eq!(AgentJobOutput::query().count().await?, 0);

    // The second call repeats a piece whose answer was lost.
    for _ in 0..2 {
        app.post(format!("{url}?position=0"))
            .token(&key)
            .body("1\n")
            .await
            .assert_no_content();
    }
    app.post(format!("{url}?position=2&done=1&timed_out=0&exit_code=3"))
        .token(&key)
        .body("2\n")
        .await
        .assert_no_content();

    let job = job.fresh().await?.unwrap();
    assert_eq!(
        (job.state, job.exit_code, job.timed_out),
        (AgentJobState::Done, Some(3), false)
    );
    let pieces = AgentJobOutput::query().order_by(AgentJobOutput::id).get().await?;
    assert_eq!(
        pieces
            .iter()
            .flat_map(|piece| piece.content.clone())
            .collect::<Vec<u8>>(),
        b"1\n2\n"
    );

    app.post(format!("{url}?position=2999999"))
        .token(&key)
        .body("too much")
        .await
        .assert_status(410);

    Ok(())
}

#[laravel::test]
async fn the_terminal_streams_what_the_agent_sends(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let (server, _, key) = connected(Server::factory().by_agent().create().await?).await?;

    let person = async {
        app.post(format!("/servers/{}/commands", server.id))
            .acting_as(&user)
            .json(json!({ "command": "uptime" }))
            .await
            .text()
    };
    let agent = async {
        let text = app.post("/agent/jobs").token(&key).await.text();
        let id: i64 = text.split(' ').nth(1).unwrap().parse().unwrap();

        assert!(text.ends_with("\nuptime"));
        // An accent cut in two by the pieces.
        app.post(format!("/agent/jobs/{id}?position=0"))
            .token(&key)
            .body(vec![b'd', 0xc3])
            .await;
        app.post(format!("/agent/jobs/{id}?position=2&done=1&timed_out=0&exit_code=7"))
            .token(&key)
            .body(vec![0xa9, b'j', 0xc3, 0xa0])
            .await;
    };
    let (text, ()) = tokio::join!(person, agent);
    let (output, summary) = text.split_once('\u{1e}').unwrap();
    let summary: serde_json::Value = serde_json::from_str(summary)?;

    assert_eq!(output, "déjà");
    assert_eq!(
        (&summary["exit_code"], &summary["timed_out"]),
        (&json!(7), &json!(false))
    );
    assert_eq!(AgentJob::query().count().await?, 0);
    assert_eq!(AgentJobOutput::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn long_commands_do_not_hold_back_the_short_ones(app: Application) -> laravel::Result<()> {
    let (server, _, key) = connected(Server::factory().by_agent().create().await?).await?;

    for _ in 0..7 {
        let mut job = waiting_job(&server, "sleep 500").await?;
        update!(job { is_long: true }).await?;
    }
    let short = waiting_job(&server, "id").await?;

    for _ in 0..6 {
        app.post("/agent/jobs").token(&key).await.assert_see("sleep 500");
    }
    app.post("/agent/jobs")
        .token(&key)
        .await
        .assert_see(&format!("job {} ", short.id));

    Ok(())
}

#[laravel::test]
async fn an_expired_command_is_never_given_then_deleted(app: Application) -> laravel::Result<()> {
    let (server, agent, _) = connected(Server::factory().by_agent().create().await?).await?;
    waiting_job(&server, "reboot").await?;

    app.travel(31.seconds());
    assert!(app::services::agent::jobs::take(&agent).await?.is_none());

    app.travel(6.minutes());
    app.command("metrics:prune").await.assert_successful();
    assert_eq!(AgentJob::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn a_metrics_agent_gets_no_command_whatever_asks_for_it(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let (server, _, key) = connected(Server::factory().by_metrics_agent().create().await?).await?;
    waiting_job(&server, "id").await?;

    app.post("/agent/jobs").token(&key).await.assert_forbidden();
    app.post("/agent/sessions").token(&key).await.assert_forbidden();

    let id = server.id;
    app.post(format!("/servers/{id}/commands"))
        .acting_as(&user)
        .json(json!({ "command": "id" }))
        .await
        .assert_see("refuse toute commande");
    app.post(format!("/servers/{id}/reboot")).acting_as(&user).await;
    for path in ["processes", "services", "containers"] {
        app.get(format!("/servers/{id}/{path}")).acting_as(&user).await;
    }
    app.post(format!("/servers/{id}/updates")).acting_as(&user).await;
    app.post(format!("/servers/{id}/inventory")).acting_as(&user).await;
    app.command("servers:check").await.assert_successful();

    // Only the one created above: nothing was even queued.
    assert_eq!(AgentJob::query().sole().await?.state, AgentJobState::Waiting);

    let page = app.get(format!("/servers/{id}?tab=terminal")).acting_as(&user).await;
    page.assert_ok()
        .assert_dont_see("data-terminal-form")
        .assert_dont_see("Redémarrer")
        .assert_see("n'envoie que ses métriques");
    app.get("/fleet")
        .acting_as(&user)
        .await
        .assert_see("n'envoie que ses métriques")
        .assert_dont_see(&format!("/servers/{id}/commands"));

    app.post("/scheduled-commands")
        .acting_as(&user)
        .form([
            ("name", "Ménage"),
            ("command", "id"),
            ("scope", &format!("server:{id}")),
            ("frequency", "daily"),
            ("time", "03:00"),
            ("weekday", "1"),
            ("month_day", "1"),
        ])
        .await
        .assert_invalid(&["scope"]);
    assert_eq!(ScheduledCommand::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn a_metrics_agent_reports_what_ssh_would_have_read(app: Application) -> laravel::Result<()> {
    let server = Server::factory().pending().create().await?;
    let (mut server, _, key) = connected(server).await?;
    update!(server {
        connection: Connection::MetricsAgent
    })
    .await?;

    app.get("/agent/sessions").token(&key).await.assert_status(202);
    app.post("/agent/reports/metrics")
        .token(&key)
        .header("x-agent-version", "1")
        .body(PROBE_OUTPUT)
        .await
        .assert_no_content();
    app.post("/agent/reports/inventory")
        .token(&key)
        .body(INVENTORY_OUTPUT)
        .await
        .assert_no_content();
    app.post("/agent/reports/secrets")
        .token(&key)
        .body("x")
        .await
        .assert_not_found();

    let server = server.fresh().await?.unwrap();
    assert_eq!(server.status, ServerStatus::Online);
    assert_eq!(server.metric("cpu.usage"), Some(37.0));
    assert!(server.inventory.is_some() && server.inventoried_at.is_some());
    assert_eq!(
        MetricSample::query()
            .filter(MetricSample::server_id.eq(server.id))
            .filter(MetricSample::at_resolution(Resolution::Minute))
            .count()
            .await?,
        1
    );
    app.get("/agent/sessions")
        .token(&key)
        .await
        .assert_ok()
        .assert_see("est maintenant visible dans le panel");

    // Another report in the same minute refreshes the figures without adding a sample.
    app.post("/agent/reports/metrics").token(&key).body(PROBE_OUTPUT).await;
    assert_eq!(
        MetricSample::query()
            .filter(MetricSample::server_id.eq(server.id))
            .filter(MetricSample::at_resolution(Resolution::Minute))
            .count()
            .await?,
        1
    );

    app.post("/agent/reports/metrics")
        .token(&key)
        .body("nonsense")
        .await
        .assert_unprocessable();

    Ok(())
}

#[laravel::test]
async fn the_reports_of_an_agent_are_limited_in_number_and_in_size(app: Application) -> laravel::Result<()> {
    let (_, _, key) = connected(Server::factory().by_metrics_agent().create().await?).await?;

    app.post("/agent/reports/metrics")
        .token(&key)
        .body(vec![b'a'; 1_100_000])
        .await
        .assert_status(413);

    for _ in 0..6 {
        app.post("/agent/reports/metrics")
            .token(&key)
            .body(PROBE_OUTPUT)
            .await
            .assert_no_content();
    }
    app.post("/agent/reports/metrics")
        .token(&key)
        .body(PROBE_OUTPUT)
        .await
        .assert_status(429);

    // The agent of another server is not held back.
    let (_, _, other) = connected(Server::factory().by_metrics_agent().create().await?).await?;
    app.post("/agent/reports/metrics")
        .token(&other)
        .body(PROBE_OUTPUT)
        .await
        .assert_no_content();

    Ok(())
}

#[laravel::test]
async fn a_full_agent_cannot_send_reports(app: Application) -> laravel::Result<()> {
    let (_, _, key) = connected(Server::factory().by_agent().create().await?).await?;

    app.post("/agent/reports/metrics")
        .token(&key)
        .body(PROBE_OUTPUT)
        .await
        .assert_forbidden();

    Ok(())
}

#[laravel::test]
async fn a_silent_agent_takes_its_server_offline_and_opens_a_problem(app: Application) -> laravel::Result<()> {
    for server in [
        Server::factory().by_metrics_agent().create().await?,
        Server::factory().by_agent().create().await?,
    ] {
        let (server, _, _) = connected(server).await?;

        // An agent that only sends its metrics is not asked anything: it stays online until its silence lasts.
        if server.connection == Connection::MetricsAgent {
            app.travel(2.minutes());
            app.command(&format!("servers:check {}", server.id)).await;
            assert_eq!(server.fresh().await?.unwrap().status, ServerStatus::Online);
        }

        app.travel(4.minutes());
        for _ in 0..6 {
            app.command(&format!("servers:check {}", server.id)).await;
            app.travel(1.minute());
        }

        let server = server.fresh().await?.unwrap();
        assert_eq!(server.status, ServerStatus::Offline);
        assert!(server.last_error.unwrap().contains("ne donne plus de nouvelles"));
        assert!(
            Problem::query()
                .filter(Problem::server_id.eq(server.id))
                .count()
                .await?
                > 0
        );
    }

    Ok(())
}

#[laravel::test]
async fn one_unanswered_command_does_not_take_a_talkative_agent_offline(app: Application) -> laravel::Result<()> {
    use app::services::ssh::ServerConnectionError;

    fake_ssh(&app).fail_on("read_counters", ServerConnectionError::NoAnswer("Pas à temps.".into()));
    let (server, _, _) = connected(Server::factory().by_agent().create().await?).await?;

    app.command("servers:check").await.assert_successful();

    let server = server.fresh().await?.unwrap();
    assert_eq!(server.status, ServerStatus::Online);
    assert_eq!(server.last_error.as_deref(), Some("Pas à temps."));

    Ok(())
}

#[laravel::test]
async fn the_api_tells_how_each_server_is_connected_without_any_secret(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let token = PersonalAccessToken::create(&user, "API").scopes(["state"]).await?;
    let ssh = create!(Server::factory() { name: "a" }).await?;
    let (server, agent, _) = connected(create!(Server::factory().by_metrics_agent() { name: "b" }).await?).await?;

    let response = app.get("/api/v1/servers").token(token.plain_text()).await;
    response.assert_ok();
    let page: serde_json::Value = serde_json::from_str(&response.text())?;
    assert_eq!(page["data"][0]["id"], json!(ssh.id));
    assert_eq!(page["data"][0]["connection"], json!("ssh"));
    assert_eq!(page["data"][0]["agent"], json!(null));
    assert_eq!(page["data"][1]["connection"], json!("agent"));
    assert_eq!(page["data"][1]["agent"]["mode"], json!("metrics"));
    assert_eq!(page["data"][1]["agent"]["version"], json!("1"));
    assert!(page["data"][1]["agent"]["last_seen_at"].is_string());

    let details = app
        .get(format!("/api/v1/servers/{}", server.id))
        .token(token.plain_text())
        .await;
    details.assert_ok().assert_see("\"mode\":\"metrics\"");
    for text in [response.text(), details.text()] {
        assert!(!text.contains(agent.key_hash.as_deref().unwrap()) && !text.contains("install_token"));
    }

    Ok(())
}
