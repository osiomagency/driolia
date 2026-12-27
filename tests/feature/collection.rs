use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use laravel::http::client;
use laravel::model::create;
use laravel::testing::prelude::*;
use tokio::sync::mpsc::UnboundedSender;

use app::models::{
    CommandLog, CustomMetric, MetricSample, Monitor, Problem, ProblemState, Reading, Resolution, Server, ServerStatus,
};
use app::services::ssh::{CommandResult, ServerConnectionError, ServerConnector};
use app::support::collector;
use app::testing::fake_ssh;

const PROBE_OUTPUT: &str = include_str!("../fixtures/probe-output.txt");
const EXTRAS_OUTPUT: &str = include_str!("../fixtures/extras-output.txt");
const INVENTORY_OUTPUT: &str = include_str!("../fixtures/inventory-output.txt");

async fn samples_of(server: &Server) -> laravel::Result<Vec<MetricSample>> {
    MetricSample::query()
        .filter(MetricSample::server_id.eq(server.id))
        .filter(MetricSample::at_resolution(Resolution::Minute))
        .order_by(MetricSample::id)
        .get()
        .await
}

async fn check_servers(app: &Application) {
    app.command("servers:check").await.assert_successful();
}

#[laravel::test]
async fn connected_servers_are_refreshed_and_pending_ones_left_alone(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to_probe(PROBE_OUTPUT);
    let mut server = Server::factory().offline().create().await?;
    let mut pending = Server::factory().pending().create().await?;

    assert!(!collector::is_running().await?);

    app.command("servers:check")
        .await
        .assert_successful()
        .assert_output_contains(&format!("{} : en ligne", server.name));

    server.refresh().await?;
    pending.refresh().await?;
    assert_eq!(server.status, ServerStatus::Online);
    assert_eq!(pending.status, ServerStatus::Pending);
    assert_eq!(pending.last_checked_at, None);
    assert!(collector::is_running().await?);

    app.travel(6.minutes());
    assert!(!collector::is_running().await?);

    Ok(())
}

#[laravel::test]
async fn only_the_requested_servers_are_checked(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to_probe(PROBE_OUTPUT);
    let requested = Server::factory().create().await?;
    let other = Server::factory().create().await?;

    app.command(&format!("servers:check {}", requested.id))
        .await
        .assert_successful();

    assert_eq!(samples_of(&requested).await?.len(), 1);
    assert_eq!(samples_of(&other).await?.len(), 0);
    assert!(!collector::is_running().await?);

    Ok(())
}

#[laravel::test]
async fn a_sample_of_the_metrics_is_kept_for_the_charts(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    fake_ssh(&app).respond_to_probe(PROBE_OUTPUT);
    let server = Server::factory().create().await?;

    check_servers(&app).await;

    let samples = samples_of(&server).await?;
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].recorded_at, laravel::now().timestamp());

    for (key, value) in [
        ("up", 1.0),
        ("cpu.usage", 37.0),
        ("memory.used_percent", 25.0),
        ("disk.used_percent[/]", 25.0),
    ] {
        assert_eq!(samples[0].readings[key], Reading::Value(value), "{key}");
    }

    Ok(())
}

#[laravel::test]
async fn at_most_one_sample_a_minute_is_kept_however_often_a_server_is_checked(
    app: Application,
) -> laravel::Result<()> {
    fake_ssh(&app).respond_to_probe(PROBE_OUTPUT);
    let server = Server::factory().create().await?;

    check_servers(&app).await;
    app.travel(20.seconds());
    check_servers(&app).await;
    assert_eq!(samples_of(&server).await?.len(), 1);

    app.travel(40.seconds());
    check_servers(&app).await;
    assert_eq!(samples_of(&server).await?.len(), 2);

    Ok(())
}

#[laravel::test]
async fn a_server_that_does_not_answer_is_recorded_as_down_without_other_metrics(
    app: Application,
) -> laravel::Result<()> {
    fake_ssh(&app).fail_on(
        "read_counters",
        ServerConnectionError::Failed("Impossible de joindre le serveur.".into()),
    );
    let server = Server::factory().create().await?;

    app.command("servers:check")
        .await
        .assert_successful()
        .assert_output_contains("hors ligne, Impossible de joindre le serveur.");

    let samples = samples_of(&server).await?;
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].readings.len(), 1);
    assert_eq!(samples[0].readings["up"], Reading::Value(0.0));

    Ok(())
}

#[laravel::test]
async fn counters_are_read_once_when_a_recent_reading_can_be_compared(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to_probe(PROBE_OUTPUT);
    Server::factory().create().await?;

    check_servers(&app).await;
    app.travel(1.minute());
    check_servers(&app).await;
    app.travel(11.minutes());
    check_servers(&app).await;

    let read_twice: Vec<_> = ssh
        .commands()
        .iter()
        .filter(|command| command.contains("read_counters"))
        .map(|probe| probe.contains("read_twice=1"))
        .collect();
    assert_eq!(read_twice, [true, false, true]);

    Ok(())
}

#[laravel::test]
async fn containers_and_custom_metrics_are_read_with_each_sample(app: Application) -> laravel::Result<()> {
    let metric = create!(CustomMetric::factory() { command: "cat 'file d'attente'" }).await?;
    let ssh = fake_ssh(&app);
    let extras = EXTRAS_OUTPUT
        .replace("@@custom_", "@@custom_0")
        .replace("@@custom_01\n", &format!("@@custom_{}\n", metric.id));
    ssh.respond_to_probe(PROBE_OUTPUT)
        .respond_to("section containers", CommandResult::new(extras, 0));
    let mut server = Server::factory().create().await?;

    check_servers(&app).await;

    server.refresh().await?;
    assert_eq!(server.metric("docker.running"), Some(2.0));
    assert_eq!(server.metric("docker.cpu[web]"), Some(12.5));
    assert_eq!(server.metric(&metric.metric_key()), Some(17.0));
    assert!(ssh.commands()[1].contains(r"sh -c 'cat '\''file d'\''attente'\''' </dev/null"));

    Ok(())
}

#[laravel::test]
async fn a_failure_to_read_the_containers_does_not_make_the_server_look_offline(
    app: Application,
) -> laravel::Result<()> {
    fake_ssh(&app).respond_to_probe(PROBE_OUTPUT).fail_on(
        "section containers",
        ServerConnectionError::Failed("Délai dépassé".into()),
    );
    let mut server = Server::factory().create().await?;

    check_servers(&app).await;

    server.refresh().await?;
    assert_eq!(server.status, ServerStatus::Online);
    assert_eq!(server.metric("docker.running"), None);

    Ok(())
}

#[laravel::test]
async fn the_inventory_is_read_once_an_hour(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to_probe(PROBE_OUTPUT)
        .respond_to("section hardware", CommandResult::new(INVENTORY_OUTPUT, 0));
    let mut server = create!(Server::factory() { inventoried_at: None::<laravel::time::Timestamp> }).await?;

    check_servers(&app).await;
    app.travel(30.minutes());
    check_servers(&app).await;

    let inventories = ssh
        .commands()
        .iter()
        .filter(|command| command.contains("section hardware"))
        .count();
    server.refresh().await?;
    assert_eq!(inventories, 1);
    assert_eq!(server.metric("updates.pending"), Some(2.0));
    assert_eq!(server.metric("updates.security"), Some(1.0));

    Ok(())
}

/// Panics for one server, and remembers how many connections were open at once.
#[derive(Default)]
struct TroublesomeConnector {
    open: AtomicUsize,
    most_open: AtomicUsize,
}

#[async_trait]
impl ServerConnector for TroublesomeConnector {
    async fn run(
        &self,
        server: &Server,
        _command: &str,
        _output: Option<UnboundedSender<String>>,
        _timeout: Option<Duration>,
    ) -> Result<CommandResult, ServerConnectionError> {
        assert_ne!(server.name, "Maudit", "this server breaks everything");

        let open = self.open.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_open.fetch_max(open, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.open.fetch_sub(1, Ordering::SeqCst);

        Ok(CommandResult::new(PROBE_OUTPUT, 0))
    }
}

#[laravel::test]
async fn servers_are_checked_together_and_a_broken_one_does_not_stop_the_others(
    app: Application,
) -> laravel::Result<()> {
    let connector = Arc::new(TroublesomeConnector::default());
    app.swap_as(Arc::clone(&connector) as Arc<dyn ServerConnector>);
    create!(Server::factory() { name: "Maudit" }).await?;
    Server::factory().count(10).create().await?;

    app.command("servers:check")
        .await
        .assert_successful()
        .assert_error_output_contains("Maudit : la vérification a échoué.");

    let sampled = MetricSample::query()
        .filter(MetricSample::at_resolution(Resolution::Minute))
        .count()
        .await?;
    assert_eq!(sampled, 10);
    assert!((2..=8).contains(&connector.most_open.load(Ordering::SeqCst)));

    Ok(())
}

#[laravel::test]
async fn every_enabled_monitor_is_checked(app: Application) -> laravel::Result<()> {
    let _http = client::fake();
    let never = None::<laravel::time::Timestamp>;
    let mut enabled = create!(Monitor::factory() { last_checked_at: never }).await?;
    let mut paused = create!(Monitor::factory() { last_checked_at: never, is_enabled: false }).await?;

    app.command("monitors:check")
        .await
        .assert_successful()
        .assert_output_contains(&format!("{} : en ligne", enabled.name));

    enabled.refresh().await?;
    paused.refresh().await?;
    assert!(enabled.last_checked_at.is_some());
    assert_eq!(paused.last_checked_at, None);

    Ok(())
}

#[laravel::test]
async fn pruning_keeps_each_resolution_for_its_own_time(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let mut kept = Vec::new();

    for (resolution, days_ago, is_kept) in [
        (Resolution::Minute, 4, false),
        (Resolution::Quarter, 16, false),
        (Resolution::Hour, 101, false),
        (Resolution::Minute, 2, true),
        (Resolution::Quarter, 14, true),
        (Resolution::Hour, 99, true),
        (Resolution::Day, 1_000, true),
    ] {
        let sample = create!(MetricSample::factory() {
            server: &server,
            resolution: resolution.seconds(),
            recorded_at: laravel::now() - days_ago.days(),
        })
        .await?;

        if is_kept {
            kept.push(sample.id);
        }
    }

    app.command("metrics:prune").await.assert_successful();

    let left = MetricSample::query()
        .order_by(MetricSample::id)
        .pluck(MetricSample::id)
        .await?;
    assert_eq!(left, kept);

    Ok(())
}

#[laravel::test]
async fn pruning_forgets_the_problems_resolved_over_a_year_ago(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let long_ago = laravel::now() - 400.days();
    let forgotten = create!(Problem::factory().resolved() { server: &server, resolved_at: &long_ago }).await?;
    let recent = create!(Problem::factory().resolved() { server: &server }).await?;
    let still_open = create!(Problem::factory() { server: &server, opened_at: &long_ago }).await?;
    CommandLog::factory().create().await?;

    app.command("metrics:prune").await.assert_successful();

    app.assert_model_missing(&forgotten).await;
    app.assert_model_exists(&recent).await;
    app.assert_model_exists(&still_open).await;
    app.assert_database_count("command_logs", 1).await;
    assert_eq!(still_open.state, ProblemState::Open);

    Ok(())
}
