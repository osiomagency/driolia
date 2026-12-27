use std::collections::BTreeMap;

use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::time::{Timestamp, ToSpan};

use app::models::{CustomMetric, MetricSample, Monitor, Reading, Readings, Resolution, Server};
use app::monitoring::history::{self, History, Window};
use app::monitoring::metric_catalog::MetricCatalog;
use app::monitoring::{sample_recorder, server_charts};
use app::support::chart::Summary;
use app::support::time_range::TimeRange;
use app::support::units::Unit;

#[laravel::test]
async fn readings_are_merged_into_longer_summaries(app: Application) -> laravel::Result<()> {
    app.travel_to("2026-05-10T14:20:00Z".parse::<Timestamp>()?);
    let server = Server::factory().create().await?;

    record(&server, &[("cpu.usage", 10.0)]).await?;
    app.travel(1.minute());
    record(&server, &[("cpu.usage", 40.0)]).await?;
    app.travel(20.minutes());
    record(&server, &[("cpu.usage", 70.0)]).await?;

    assert_eq!(processor_summaries(&server, Resolution::Minute).await?.len(), 3);
    assert_eq!(
        processor_summaries(&server, Resolution::Quarter).await?,
        [
            ("14:15".to_owned(), (10.0, 25.0, 40.0, 2)),
            ("14:30".to_owned(), (70.0, 70.0, 70.0, 1)),
        ]
    );
    assert_eq!(
        processor_summaries(&server, Resolution::Hour).await?,
        [("14:00".to_owned(), (10.0, 40.0, 70.0, 3))]
    );
    assert_eq!(
        processor_summaries(&server, Resolution::Day).await?,
        [("00:00".to_owned(), (10.0, 40.0, 70.0, 3))]
    );

    Ok(())
}

#[laravel::test]
async fn a_metric_that_appears_later_does_not_disturb_the_others(_app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;

    record(&server, &[("up", 0.0)]).await?;
    record(&server, &[("up", 1.0), ("cpu.usage", 30.0)]).await?;

    let day = MetricSample::query()
        .filter(MetricSample::at_resolution(Resolution::Day))
        .sole()
        .await?;

    assert_eq!(day.readings["up"].summary(), (0.0, 0.5, 1.0, 2));
    assert_eq!(day.readings["cpu.usage"].summary(), (30.0, 30.0, 30.0, 1));

    Ok(())
}

#[laravel::test]
async fn history_covers_only_the_requested_period(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let server = Server::factory().create().await?;

    for (minutes_ago, usage) in [(50, 90.0), (10, 20.0), (1, 40.0)] {
        sample(
            &server,
            Resolution::Minute,
            minutes_ago,
            &[("cpu.usage", Reading::Value(usage))],
        )
        .await?;
    }

    let last_hour = History::of((&server).into(), TimeRange::Hour, None).await?;
    assert_eq!(last_hour.summary("cpu.usage"), Some(summary(20.0, 50.0, 90.0, 40.0)));

    app.travel(20.minutes());

    let last_hour = History::of((&server).into(), TimeRange::Hour, None).await?;
    assert_eq!(last_hour.summary("cpu.usage"), Some(summary(20.0, 30.0, 40.0, 40.0)));

    Ok(())
}

#[laravel::test]
async fn a_long_period_reads_the_summaries_and_keeps_their_extremes(_app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let day = 24 * 60;

    sample(
        &server,
        Resolution::Hour,
        20 * day,
        &[("cpu.usage", Reading::Summary(5.0, 20.0, 100.0, 60))],
    )
    .await?;
    sample(
        &server,
        Resolution::Hour,
        2 * day,
        &[("cpu.usage", Reading::Summary(1.0, 50.0, 60.0, 20))],
    )
    .await?;
    sample(
        &server,
        Resolution::Day,
        2 * day,
        &[("cpu.usage", Reading::Value(99.0))],
    )
    .await?;

    let history = History::of((&server).into(), TimeRange::Month, None).await?;

    assert_eq!(history.summary("cpu.usage"), Some(summary(1.0, 27.5, 100.0, 50.0)));

    Ok(())
}

#[laravel::test]
async fn neighbours_are_merged_when_a_chart_cannot_show_every_sample(app: Application) -> laravel::Result<()> {
    app.travel_to("2026-05-10T12:00:00Z".parse::<Timestamp>()?);
    let samples: Vec<_> = (0..1_440)
        .map(|minute| (minute, if minute % 2 == 0 { 10.0 } else { 30.0 }))
        .collect();
    let server = Server::factory().create().await?;

    for (minute, usage) in samples {
        sample(
            &server,
            Resolution::Minute,
            minute,
            &[("cpu.usage", Reading::Value(usage))],
        )
        .await?;
    }

    let history = History::of((&server).into(), TimeRange::Day, None).await?;
    let points = &history.series["cpu.usage"];

    assert!((240..=241).contains(&points.len()), "{} points", points.len());
    assert_eq!(history.gap_seconds, 900);
    assert_eq!(
        (points[1].lowest, points[1].average, points[1].highest, points[1].count),
        (10.0, 20.0, 30.0, 6)
    );

    Ok(())
}

#[laravel::test]
async fn a_period_is_read_from_the_lightest_samples_that_are_still_kept(app: Application) -> laravel::Result<()> {
    app.travel_to("2026-05-10T12:00:00Z".parse::<Timestamp>()?);
    let now = laravel::now().timestamp();
    let window = |start_hours_ago: i64, hours: i64, points| {
        let from = now - start_hours_ago.hours();

        Window::between(from, from + hours.hours(), points)
    };
    const DAY: i64 = 24;

    for (start, hours, points, resolution, step) in [
        (1, 1, 240, Resolution::Minute, 60),
        (DAY, DAY, 240, Resolution::Minute, 420),
        (DAY, DAY, 24, Resolution::Hour, 7_200),
        (7 * DAY, 7 * DAY, 240, Resolution::Quarter, 2_700),
        (30 * DAY, 30 * DAY, 240, Resolution::Hour, 14_400),
        (365 * DAY, 365 * DAY, 240, Resolution::Day, 172_800),
        // One hour, but too old for the minutes, then for the quarters, then for the hours.
        (4 * DAY, 1, 240, Resolution::Quarter, 900),
        (20 * DAY, 1, 240, Resolution::Hour, 3_600),
        (200 * DAY, 1, 240, Resolution::Day, 86_400),
        // Nothing is kept for that long.
        (9_000 * DAY, 9_000 * DAY, 240, Resolution::Day, 432_000),
    ] {
        let window = window(start, hours, points)?;

        assert_eq!(
            (window.resolution, window.step),
            (resolution, step),
            "{hours} h from {start} h ago"
        );
    }

    Ok(())
}

#[laravel::test]
async fn history_finds_every_instance_of_a_metric(_app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let readings = [("net.in[eth0]", 1.0), ("net.in[eth1]", 2.0), ("net.input", 3.0)];
    sample(
        &server,
        Resolution::Minute,
        1,
        &readings.map(|(key, value)| (key, Reading::Value(value))),
    )
    .await?;

    let history = History::of((&server).into(), TimeRange::Hour, None).await?;

    assert_eq!(history.keys_of("net.in"), ["net.in[eth0]", "net.in[eth1]"]);

    Ok(())
}

#[laravel::test]
async fn an_empty_history_gives_an_empty_chart(_app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let history = History::of((&server).into(), TimeRange::Day, None).await?;

    assert_eq!(history.summary("cpu.usage"), None);
    assert!(
        history
            .chart(&[("cpu.usage", "Processeur")], Unit::Percent, None)
            .is_empty()
    );
    assert!(server_charts::groups(&MetricCatalog::default(), &history).is_empty());
    assert!(server_charts::busiest(&history).is_empty());

    Ok(())
}

#[laravel::test]
async fn each_source_only_gets_its_own_recent_samples(_app: Application) -> laravel::Result<()> {
    let servers = Server::factory().count(2).create().await?;
    let monitor = Monitor::factory().create().await?;

    sample(
        &servers[0],
        Resolution::Minute,
        5,
        &[("cpu.usage", Reading::Value(1.0))],
    )
    .await?;
    sample(
        &servers[0],
        Resolution::Minute,
        30,
        &[("cpu.usage", Reading::Value(2.0))],
    )
    .await?;
    sample(
        &servers[0],
        Resolution::Minute,
        90,
        &[("cpu.usage", Reading::Value(3.0))],
    )
    .await?;
    sample(
        &servers[0],
        Resolution::Quarter,
        5,
        &[("cpu.usage", Reading::Value(4.0))],
    )
    .await?;
    sample(
        &servers[1],
        Resolution::Minute,
        5,
        &[("cpu.usage", Reading::Value(5.0))],
    )
    .await?;
    create!(MetricSample::factory() { monitor: &monitor }).await?;

    let of_first = history::recent_samples((&servers[0]).into()).await?;
    let usages: Vec<_> = of_first
        .iter()
        .map(|sample| sample.readings["cpu.usage"].summary().1)
        .collect();
    assert_eq!(usages, [2.0, 1.0]);
    assert_eq!(
        History::of_last_hour(&of_first).summary("cpu.usage"),
        Some(summary(1.0, 1.5, 2.0, 1.0))
    );

    let by_server = history::recent_samples_by_server(&[servers[0].id, servers[1].id]).await?;
    assert_eq!(by_server[&servers[0].id].len(), 2);
    assert_eq!(by_server[&servers[1].id].len(), 1);

    let by_monitor = history::recent_samples_by_monitor(&[monitor.id]).await?;
    assert_eq!(by_monitor[&monitor.id].len(), 1);

    Ok(())
}

#[laravel::test]
async fn a_server_page_gets_its_charts_by_group_the_busiest_first(_app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let queue = create!(CustomMetric::factory() { name: "File d'attente" }).await?;
    let custom_key = queue.metric_key();
    let interfaces: Vec<_> = (0..8).map(|index| format!("net.in[eth{index}]")).collect();
    let mut readings = vec![
        ("cpu.usage", Reading::Value(20.0)),
        ("io.read[sda]", Reading::Value(10.0)),
        ("io.write[sda]", Reading::Value(30.0)),
        ("io.read[sdb]", Reading::Value(90.0)),
        ("disk.used_percent[/]", Reading::Value(40.0)),
        ("disk.used_percent[/data]", Reading::Value(70.0)),
        (custom_key.as_str(), Reading::Value(12.0)),
    ];
    readings.extend(
        interfaces
            .iter()
            .enumerate()
            .map(|(index, key)| (key.as_str(), Reading::Value(index as f64))),
    );
    sample(&server, Resolution::Minute, 1, &readings).await?;

    let history = History::of((&server).into(), TimeRange::Hour, None).await?;
    let groups: BTreeMap<_, _> = server_charts::groups(&MetricCatalog::load().await?, &history)
        .into_iter()
        .map(|group| (group.label, group.charts))
        .collect();
    let titles = |group: &str| -> Vec<&str> { groups[group].iter().map(|chart| chart.title.as_str()).collect() };

    assert_eq!(
        groups.keys().collect::<Vec<_>>(),
        ["Disques", "Personnalisées", "Processeur", "Réseau"]
    );
    assert_eq!(titles("Processeur"), ["Utilisation"]);
    assert_eq!(titles("Disques"), ["Espace utilisé", "Débit de sdb", "Débit de sda"]);
    assert_eq!(titles("Personnalisées"), ["File d'attente"]);
    assert_eq!(titles("Réseau").len(), server_charts::MAX_LINES);
    assert_eq!(titles("Réseau")[0], "Trafic de eth7");

    let filesystems: Vec<_> = groups["Disques"][0]
        .chart
        .lines
        .iter()
        .map(|line| &line.label)
        .collect();
    assert_eq!(filesystems, ["/data", "/"]);

    let busiest: Vec<_> = server_charts::busiest(&history)
        .into_iter()
        .map(|chart| chart.title)
        .collect();
    assert_eq!(busiest, ["Trafic de eth7", "Débit de sdb"]);

    Ok(())
}

fn summary(lowest: f64, average: f64, highest: f64, last: f64) -> Summary {
    Summary {
        lowest,
        average,
        highest,
        last,
    }
}

async fn record(server: &Server, readings: &[(&str, f64)]) -> laravel::Result<()> {
    let readings: Readings = readings
        .iter()
        .map(|(key, value)| ((*key).to_owned(), *value))
        .collect();

    sample_recorder::record(server.into(), &readings, laravel::now().timestamp()).await
}

async fn sample(
    server: &Server,
    resolution: Resolution,
    minutes_ago: i64,
    readings: &[(&str, Reading)],
) -> laravel::Result<()> {
    let readings: BTreeMap<_, _> = readings
        .iter()
        .map(|(key, reading)| ((*key).to_owned(), *reading))
        .collect();

    create!(MetricSample::factory() {
        server: server,
        resolution: resolution.seconds(),
        recorded_at: laravel::now().timestamp() - minutes_ago.minutes(),
        readings,
    })
    .await?;

    Ok(())
}

/// Time of day and summary of the processor use, oldest first.
async fn processor_summaries(
    server: &Server,
    resolution: Resolution,
) -> laravel::Result<Vec<(String, (f64, f64, f64, u64))>> {
    let samples = MetricSample::query()
        .filter(MetricSample::server_id.eq(server.id))
        .filter(MetricSample::at_resolution(resolution))
        .order_by(MetricSample::recorded_at)
        .get()
        .await?;

    Ok(samples
        .iter()
        .map(|sample| {
            (
                sample.recorded_at.format("%H:%M").to_string(),
                sample.readings["cpu.usage"].summary(),
            )
        })
        .collect())
}
