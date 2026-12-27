use laravel::cache;
use laravel::model::create;
use laravel::prelude::*;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;

use app::models::{CustomMetric, MetricSample, Problem, Reading, Readings, Resolution, Server, ServerStatus, User};
use app::monitoring::sample_recorder;
use app::services::server_monitor;
use app::services::ssh::{CommandResult, ServerConnectionError};
use app::support::scope::Scope;
use app::testing::{FakeServerConnector, fake_ssh};

const PROBE: &str = include_str!("../fixtures/probe-output.txt");
const EXTRAS: &str = include_str!("../fixtures/extras-output.txt");

fn unreachable() -> ServerConnectionError {
    ServerConnectionError::Failed("Impossible de joindre le serveur.".into())
}

async fn samples(server: &Server, resolution: Resolution) -> laravel::Result<Vec<MetricSample>> {
    MetricSample::query()
        .filter(MetricSample::server_id.eq(server.id) & MetricSample::at_resolution(resolution))
        .order_by(MetricSample::recorded_at)
        .get()
        .await
}

/// Lowest, average, highest and count of the processor use in each period.
async fn summaries(server: &Server, resolution: Resolution) -> laravel::Result<Vec<(f64, f64, f64, u64)>> {
    Ok(samples(server, resolution)
        .await?
        .iter()
        .map(|sample| sample.readings["cpu.usage"].summary())
        .collect())
}

/// Whether each probe read the counters twice.
fn probes(ssh: &FakeServerConnector) -> Vec<bool> {
    ssh.commands()
        .iter()
        .filter(|command| command.contains("read_counters"))
        .map(|command| command.contains("read_twice=1"))
        .collect()
}

#[laravel::test]
async fn a_server_that_answers_comes_back_online(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to_probe(PROBE);
    let user = User::factory().create().await?;
    let mut server = create!(Server::factory().offline() { name: "web-1" }).await?;

    app.post(format!("/servers/{}/check", server.id))
        .acting_as(&user)
        .await
        .assert_redirect_to(format!("/servers/{}", server.id))
        .assert_session_has("status", "web-1 répond correctement.");

    server.refresh().await?;

    assert_eq!(server.status, ServerStatus::Online);
    assert_eq!(server.last_error, None);
    assert_eq!(server.metric("cpu.usage"), Some(37.0));
    assert_eq!(server.info.as_ref().unwrap().hostname, "web-prod-1");

    Ok(())
}

#[laravel::test]
async fn a_server_that_does_not_answer_goes_offline_and_says_why(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).fail_on("read_counters", unreachable());
    let user = User::factory().create().await?;
    let mut server = Server::factory().create().await?;

    app.post(format!("/servers/{}/check", server.id))
        .acting_as(&user)
        .await
        .assert_redirect_to(format!("/servers/{}", server.id))
        .assert_invalid(&["connection"]);

    server.refresh().await?;

    assert_eq!(server.status, ServerStatus::Offline);
    assert_eq!(server.last_error.as_deref(), Some("Impossible de joindre le serveur."));
    assert_eq!(server.metric("memory.used_percent"), Some(25.0));

    let samples = samples(&server, Resolution::Minute).await?;
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].readings.0, [("up".to_owned(), Reading::Value(0.0))].into());

    Ok(())
}

#[laravel::test]
async fn guests_cannot_check_a_server(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;

    app.post(format!("/servers/{}/check", server.id))
        .await
        .assert_redirect_to("/login");

    ssh.assert_nothing_ran();

    Ok(())
}

#[laravel::test]
async fn the_pages_refresh_their_part_of_the_server(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to_probe(PROBE);
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let url = format!("/servers/{}/check", server.id);

    app.post(&url)
        .header("hx-request", "true")
        .form([("view", "overview")])
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_view_is("servers.partials.overview")
        .assert_see("37 %");

    app.post(&url)
        .header("hx-request", "true")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_view_is("servers.partials.row")
        .assert_see(&server.name);

    Ok(())
}

#[laravel::test]
async fn a_pending_server_stays_pending_until_it_answers(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.fail_on("read_counters", unreachable());
    let mut server = Server::factory().pending().create().await?;

    assert!(!server_monitor::check(&mut server).await?);
    server.refresh().await?;

    assert_eq!(server.status, ServerStatus::Pending);
    assert!(server.last_error.is_some());
    assert!(server.connect_token.is_some());
    assert!(samples(&server, Resolution::Minute).await?.is_empty());

    ssh.forget_responses().respond_to_probe(PROBE);

    assert!(server_monitor::check(&mut server).await?);
    server.refresh().await?;

    assert_eq!(server.status, ServerStatus::Online);
    assert_eq!(server.last_error, None);
    assert_eq!(server.connect_token, None);
    assert!(server.last_seen_at.is_some());

    Ok(())
}

#[laravel::test]
async fn a_probe_that_takes_too_long_or_is_not_linux_is_a_failure(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let late = CommandResult {
        output: PROBE.into(),
        timed_out: true,
        ..CommandResult::default()
    };
    ssh.respond_to("read_counters", late);
    let mut server = create!(Server::factory() { name: "web-1" }).await?;

    assert!(!server_monitor::check(&mut server).await?);
    assert_eq!(server.last_error.as_deref(), Some("web-1 n'a pas répondu à temps."));

    ssh.forget_responses().respond_to_probe("'export' is not recognized");

    assert!(!server_monitor::check(&mut server).await?);
    assert_eq!(
        server.last_error.as_deref(),
        Some("Le serveur n'a pas renvoyé les métriques attendues (Linux requis).")
    );

    Ok(())
}

#[laravel::test]
async fn an_endless_error_is_cut(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).fail_on("read_counters", ServerConnectionError::Failed("é".repeat(5_000)));
    let mut server = Server::factory().create().await?;

    server_monitor::check(&mut server).await?;

    assert_eq!(server.last_error.unwrap().chars().count(), 503);

    Ok(())
}

#[laravel::test]
async fn keeps_a_sample_of_the_metrics_for_the_charts(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    fake_ssh(&app).respond_to_probe(PROBE);
    let mut server = Server::factory().create().await?;

    server_monitor::check(&mut server).await?;

    let samples = samples(&server, Resolution::Minute).await?;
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
async fn keeps_at_most_one_sample_a_minute_however_often_a_server_is_checked(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    fake_ssh(&app).respond_to_probe(PROBE);
    let mut server = Server::factory().create().await?;

    server_monitor::check(&mut server).await?;
    app.travel(20.seconds());
    server_monitor::check(&mut server).await?;
    assert_eq!(samples(&server, Resolution::Minute).await?.len(), 1);

    app.travel(40.seconds());
    server_monitor::check(&mut server).await?;
    assert_eq!(samples(&server, Resolution::Minute).await?.len(), 2);

    Ok(())
}

#[laravel::test]
async fn two_checks_at_once_record_one_sample(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to_probe(PROBE);
    let mut server = Server::factory().create().await?;
    // The page of the server was loaded before the other check recorded its sample.
    let mut same_server = Server::find_or_fail(server.id).await?;

    server_monitor::check(&mut server).await?;
    server_monitor::check(&mut same_server).await?;
    assert_eq!(samples(&server, Resolution::Minute).await?.len(), 1);

    app.travel(1.minute());
    let lock = cache::lock(&format!("sample-server-{}", server.id), 90.seconds())?;
    assert!(lock.acquire().await?);

    assert!(server_monitor::check(&mut server).await?);
    assert_eq!(samples(&server, Resolution::Minute).await?.len(), 1);

    Ok(())
}

#[laravel::test]
async fn counters_are_read_once_when_a_recent_reading_can_be_compared(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ssh = fake_ssh(&app);
    ssh.respond_to_probe(PROBE);
    let mut server = Server::factory().create().await?;

    server_monitor::check(&mut server).await?;
    app.travel(1.minute());
    server_monitor::check(&mut server).await?;
    app.travel(11.minutes());
    server_monitor::check(&mut server).await?;

    assert_eq!(probes(&ssh), [true, false, true]);

    Ok(())
}

#[laravel::test]
async fn reads_containers_and_custom_metrics_with_each_sample(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ssh = fake_ssh(&app);
    let metric = create!(CustomMetric::factory() { command: "cat 'file d'attente'" }).await?;
    let custom_key = format!("custom.value[{}]", metric.id);
    let extras = EXTRAS
        .replace("@@custom_", "@@custom_0")
        .replace("@@custom_01\n", &format!("@@custom_{}\n", metric.id));
    ssh.respond_to_probe(PROBE)
        .respond_to("section containers", CommandResult::new(extras, 0));
    let mut server = Server::factory().create().await?;

    server_monitor::check(&mut server).await?;

    let read = |server: &Server| {
        ["docker.running", "docker.cpu[web]", custom_key.as_str()].map(|key| server.metric(key).unwrap_or_default())
    };

    assert_eq!(read(&server), [2.0, 12.5, 17.0]);
    assert!(ssh.commands()[1].contains(r"sh -c 'cat '\''file d'\''attente'\''' </dev/null"));

    // Not read again before the next sample, but still there.
    app.travel(20.seconds());
    server_monitor::check(&mut server).await?;
    server.refresh().await?;

    assert_eq!(ssh.commands().len(), 3);
    assert_eq!(read(&server), [2.0, 12.5, 17.0]);

    Ok(())
}

#[laravel::test]
async fn only_reads_the_custom_metrics_of_the_server(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to_probe(PROBE);
    let mut server = Server::factory().create().await?;
    let other = Server::factory().create().await?;
    create!(CustomMetric::factory() { command: "echo everywhere" }).await?;
    create!(CustomMetric::factory() { scope: Scope::server(server.id), command: "echo here" }).await?;
    create!(CustomMetric::factory() { scope: Scope::server(other.id), command: "echo elsewhere" }).await?;

    server_monitor::check(&mut server).await?;

    let extras = &ssh.commands()[1];
    assert!(extras.contains("echo everywhere") && extras.contains("echo here"));
    assert!(!extras.contains("echo elsewhere"));

    Ok(())
}

#[laravel::test]
async fn a_failure_to_read_the_containers_does_not_make_the_server_look_offline(
    app: Application,
) -> laravel::Result<()> {
    fake_ssh(&app).respond_to_probe(PROBE).fail_on(
        "section containers",
        ServerConnectionError::Failed("Délai dépassé".into()),
    );
    let mut server = Server::factory().create().await?;

    assert!(server_monitor::check(&mut server).await?);
    server.refresh().await?;

    assert_eq!(server.status, ServerStatus::Online);
    assert_eq!(server.metric("docker.running"), None);

    Ok(())
}

#[laravel::test]
async fn a_server_that_stops_answering_raises_a_problem(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    fake_ssh(&app).fail_on("read_counters", unreachable());
    let mut server = Server::factory().create().await?;

    for _ in 0..10 {
        server_monitor::check(&mut server).await?;
        app.travel(1.minute());
    }

    let problems = Problem::query()
        .filter(Problem::server_id.eq(server.id) & Problem::is_open())
        .get()
        .await?;

    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].metric_key, "up");
    assert_eq!(problems[0].detail.as_deref(), Some("Impossible de joindre le serveur."));

    Ok(())
}

#[laravel::test]
async fn readings_are_merged_into_longer_summaries(app: Application) -> laravel::Result<()> {
    app.travel_to("2026-05-10T14:20:00Z".parse::<Timestamp>().unwrap());
    let server = Server::factory().create().await?;

    record(&server, 10.0).await?;
    app.travel(1.minute());
    record(&server, 40.0).await?;
    app.travel(20.minutes());
    record(&server, 70.0).await?;

    assert_eq!(samples(&server, Resolution::Minute).await?.len(), 3);
    assert_eq!(
        summaries(&server, Resolution::Quarter).await?,
        [(10.0, 25.0, 40.0, 2), (70.0, 70.0, 70.0, 1)]
    );
    assert_eq!(summaries(&server, Resolution::Hour).await?, [(10.0, 40.0, 70.0, 3)]);
    assert_eq!(summaries(&server, Resolution::Day).await?, [(10.0, 40.0, 70.0, 3)]);

    let periods: Vec<_> = samples(&server, Resolution::Quarter)
        .await?
        .iter()
        .map(|sample| sample.recorded_at.to_string())
        .collect();
    assert_eq!(periods, ["2026-05-10T14:15:00Z", "2026-05-10T14:30:00Z"]);

    Ok(())
}

#[laravel::test]
async fn a_moment_recorded_twice_is_counted_once(app: Application) -> laravel::Result<()> {
    app.freeze_time();
    let server = Server::factory().create().await?;
    let first = laravel::now().timestamp();

    record(&server, 10.0).await?;
    record(&server, 90.0).await?;
    app.travel(1.second());
    record(&server, 20.0).await?;
    sample_recorder::record((&server).into(), &usage(90.0), first).await?;

    assert_eq!(samples(&server, Resolution::Minute).await?.len(), 2);
    assert_eq!(summaries(&server, Resolution::Day).await?, [(10.0, 15.0, 20.0, 2)]);

    Ok(())
}

#[laravel::test]
async fn a_metric_that_appears_later_does_not_disturb_the_others(app: Application) -> laravel::Result<()> {
    app.travel_to("2026-05-10T14:20:00Z".parse::<Timestamp>().unwrap());
    let server = Server::factory().create().await?;
    let down: Readings = [("up".to_owned(), 0.0)].into();
    let up: Readings = [
        ("up".to_owned(), 1.0),
        ("cpu.usage".to_owned(), 30.0),
        ("load.1".to_owned(), f64::NAN),
    ]
    .into();

    sample_recorder::record((&server).into(), &down, laravel::now().timestamp()).await?;
    app.travel(1.minute());
    sample_recorder::record((&server).into(), &up, laravel::now().timestamp()).await?;

    let day = samples(&server, Resolution::Day).await?;
    assert_eq!(day.len(), 1);
    assert_eq!(
        day[0].readings.0,
        [
            ("cpu.usage".to_owned(), Reading::Summary(30.0, 30.0, 30.0, 1)),
            ("up".to_owned(), Reading::Summary(0.0, 0.5, 1.0, 2)),
        ]
        .into()
    );

    Ok(())
}

fn usage(usage: f64) -> Readings {
    [("cpu.usage".to_owned(), usage)].into()
}

async fn record(server: &Server, percent: f64) -> laravel::Result<()> {
    sample_recorder::record(server.into(), &usage(percent), laravel::now().timestamp()).await
}
