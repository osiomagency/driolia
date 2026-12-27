use std::collections::BTreeMap;

use laravel::http::client::{self, HttpFake};
use laravel::model::{create, update};
use laravel::testing::prelude::*;

use app::models::{
    AlertOperator, AlertRule, AlertRuleFactory, Monitor, NotificationChannel, Problem, ProblemState, Server,
    ServerGroup, Severity, Source,
};
use app::monitoring::problem_detector;
use app::support::scope::Scope;

const GIBIBYTE: f64 = 1024.0 * 1024.0 * 1024.0;

/// A server watched by a single rule, instead of the default ones. The clock is stopped.
async fn server_with_only(app: &Application, rule: AlertRuleFactory) -> laravel::Result<Server> {
    app.freeze_time();
    AlertRule::query().delete().await?;
    rule.create().await?;

    Server::factory().create().await
}

fn rule_above(threshold: f64) -> AlertRuleFactory {
    AlertRule::factory().state(move |rule, _| rule.threshold(threshold))
}

fn rule_after(minutes: i64) -> AlertRuleFactory {
    AlertRule::factory().state(move |rule, _| rule.for_minutes(minutes))
}

async fn evaluate<'a>(source: impl Into<Source<'a>>, readings: &[(&str, f64)]) -> laravel::Result<()> {
    let readings: BTreeMap<String, f64> = readings
        .iter()
        .map(|(key, value)| ((*key).to_owned(), *value))
        .collect();

    problem_detector::evaluate(source.into(), &readings).await
}

/// Reads the processor usage once a minute.
async fn evaluate_each_minute(app: &Application, server: &Server, usages: &[f64]) -> laravel::Result<()> {
    for usage in usages {
        evaluate(server, &[("cpu.usage", *usage)]).await?;
        app.travel(1.minute());
    }

    Ok(())
}

async fn open_problems<'a>(source: impl Into<Source<'a>>) -> laravel::Result<Vec<Problem>> {
    Problem::query()
        .filter(source.into().has_problem() & Problem::is_open())
        .order_by(Problem::id)
        .get()
        .await
}

fn sent_events(http: &HttpFake) -> Vec<String> {
    http.sent()
        .iter()
        .map(|request| request.data()["event"].as_str().unwrap().to_owned())
        .collect()
}

#[laravel::test]
async fn crossing_a_threshold_opens_a_problem_that_explains_itself(app: Application) -> laravel::Result<()> {
    let server = server_with_only(&app, rule_above(50.0)).await?;

    evaluate(&server, &[("cpu.usage", 80.0)]).await?;

    let [problem] = &open_problems(&server).await?[..] else {
        panic!("one problem should be open");
    };
    assert_eq!(problem.title(), "Processeur chargé");
    assert_eq!(
        problem.detail.as_deref(),
        Some("Processeur utilisé : 80 % (seuil : 50 %).")
    );
    assert_eq!(problem.severity, Severity::Warning);

    Ok(())
}

#[laravel::test]
async fn reaching_the_threshold_exactly_is_not_crossing_it(app: Application) -> laravel::Result<()> {
    let server = server_with_only(&app, rule_above(50.0)).await?;

    evaluate(&server, &[("cpu.usage", 50.0)]).await?;

    app.assert_database_empty("problems").await;

    Ok(())
}

#[laravel::test]
async fn a_short_peak_does_not_open_a_problem(app: Application) -> laravel::Result<()> {
    let server = server_with_only(&app, rule_after(5)).await?;

    evaluate(&server, &[("cpu.usage", 80.0)]).await?;
    assert!(open_problems(&server).await?.is_empty());

    app.travel(3.minutes());
    evaluate(&server, &[("cpu.usage", 20.0)]).await?;

    app.assert_database_empty("problems").await;

    Ok(())
}

#[laravel::test]
async fn a_lasting_breach_opens_the_problem_once_its_delay_has_passed(app: Application) -> laravel::Result<()> {
    let server = server_with_only(&app, rule_after(5)).await?;

    evaluate(&server, &[("cpu.usage", 80.0)]).await?;
    app.travel(4.minutes());
    evaluate(&server, &[("cpu.usage", 80.0)]).await?;
    assert!(open_problems(&server).await?.is_empty());

    app.travel(1.minute());
    evaluate(&server, &[("cpu.usage", 80.0)]).await?;

    let problem = Problem::query().sole().await?;
    assert_eq!(problem.state, ProblemState::Open);
    assert_eq!(problem.duration_in_seconds(), 300);
    assert_eq!(
        problem.opened_at.unwrap().as_second(),
        laravel::now().timestamp().as_second()
    );

    Ok(())
}

#[laravel::test]
async fn a_problem_is_resolved_after_two_minutes_back_to_normal(app: Application) -> laravel::Result<()> {
    let server = server_with_only(&app, rule_above(50.0)).await?;
    evaluate(&server, &[("cpu.usage", 80.0)]).await?;

    app.travel(1.minute());
    evaluate(&server, &[("cpu.usage", 20.0)]).await?;
    assert_eq!(Problem::query().sole().await?.state, ProblemState::Open);

    app.travel(2.minutes());
    evaluate(&server, &[("cpu.usage", 20.0)]).await?;

    let problem = Problem::query().sole().await?;
    assert_eq!(problem.state, ProblemState::Resolved);
    assert!(problem.resolved_at.is_some());

    Ok(())
}

#[laravel::test]
async fn a_value_that_hovers_around_the_threshold_stays_one_problem(app: Application) -> laravel::Result<()> {
    let server = server_with_only(&app, rule_above(50.0)).await?;

    evaluate_each_minute(&app, &server, &[80.0, 20.0, 80.0, 20.0, 80.0]).await?;

    assert_eq!(Problem::query().sole().await?.state, ProblemState::Open);

    Ok(())
}

#[laravel::test]
async fn each_disk_has_its_own_problem(app: Application) -> laravel::Result<()> {
    let rule = rule_above(80.0).state(|rule, _| rule.name("Disque presque plein").metric("disk.used_percent"));
    let server = server_with_only(&app, rule).await?;

    evaluate(
        &server,
        &[
            ("disk.used_percent[/]", 85.0),
            ("disk.free[/]", 2.0 * GIBIBYTE),
            ("disk.used_percent[/data]", 95.0),
            ("disk.free[/data]", GIBIBYTE),
            ("disk.used_percent[/home]", 10.0),
        ],
    )
    .await?;

    let problems = open_problems(&server).await?;
    let titles: Vec<String> = problems.iter().map(Problem::title).collect();
    assert_eq!(titles, ["Disque presque plein (/)", "Disque presque plein (/data)"]);
    assert_eq!(problems[0].detail.as_deref(), Some("Rempli à 85 %, il reste 2,0 Go."));

    Ok(())
}

#[laravel::test]
async fn only_the_most_serious_rule_speaks_about_the_same_metric(app: Application) -> laravel::Result<()> {
    let server = server_with_only(&app, rule_above(80.0)).await?;
    create!(AlertRule::factory() { threshold: 90.0, severity: Severity::Critical, name: "Processeur saturé" }).await?;

    evaluate(&server, &[("cpu.usage", 85.0)]).await?;
    let problems = open_problems(&server).await?;
    assert_eq!((problems.len(), problems[0].name.as_str()), (1, "Processeur chargé"));

    evaluate(&server, &[("cpu.usage", 95.0)]).await?;
    let problems = open_problems(&server).await?;
    assert_eq!((problems.len(), problems[0].name.as_str()), (1, "Processeur saturé"));

    Ok(())
}

#[laravel::test]
async fn a_rule_written_for_one_server_replaces_the_general_one_there(app: Application) -> laravel::Result<()> {
    let server = server_with_only(&app, rule_above(50.0)).await?;
    let other = Server::factory().create().await?;
    create!(AlertRule::factory() { scope: Scope::server(server.id), threshold: 90.0 }).await?;

    evaluate(&server, &[("cpu.usage", 80.0)]).await?;
    evaluate(&other, &[("cpu.usage", 80.0)]).await?;

    assert!(open_problems(&server).await?.is_empty());
    assert_eq!(open_problems(&other).await?.len(), 1);

    Ok(())
}

#[laravel::test]
async fn a_disabled_exception_silences_the_general_rule_for_its_server(app: Application) -> laravel::Result<()> {
    let server = server_with_only(&app, rule_above(50.0)).await?;
    create!(AlertRule::factory() { scope: Scope::server(server.id), is_enabled: false }).await?;

    evaluate(&server, &[("cpu.usage", 80.0)]).await?;

    app.assert_database_empty("problems").await;

    Ok(())
}

#[laravel::test]
async fn an_outage_keeps_the_other_problems_as_they_were(app: Application) -> laravel::Result<()> {
    let mut server = server_with_only(&app, rule_above(50.0)).await?;
    create!(AlertRule::factory() {
        name: "Serveur injoignable",
        metric: "up",
        operator: AlertOperator::Below,
        threshold: 1.0,
        severity: Severity::Critical,
    })
    .await?;
    evaluate(&server, &[("up", 1.0), ("cpu.usage", 80.0)]).await?;
    update!(server {
        last_error: "Délai dépassé"
    })
    .await?;

    for _ in 0..5 {
        app.travel(1.minute());
        evaluate(&server, &[("up", 0.0)]).await?;
    }

    let problems = open_problems(&server).await?;
    let names: Vec<&str> = problems.iter().map(|problem| problem.name.as_str()).collect();
    assert_eq!(names, ["Processeur chargé", "Serveur injoignable"]);
    assert_eq!(problems[1].detail.as_deref(), Some("Délai dépassé"));

    Ok(())
}

#[laravel::test]
async fn a_disk_that_is_gone_closes_its_problem(app: Application) -> laravel::Result<()> {
    let server = server_with_only(&app, rule_above(80.0).state(|rule, _| rule.metric("disk.used_percent"))).await?;
    evaluate(&server, &[("up", 1.0), ("disk.used_percent[/mnt/usb]", 95.0)]).await?;

    evaluate(&server, &[("up", 1.0)]).await?;
    app.travel(2.minutes());
    evaluate(&server, &[("up", 1.0)]).await?;

    assert_eq!(Problem::query().sole().await?.state, ProblemState::Resolved);

    Ok(())
}

#[laravel::test]
async fn a_problem_whose_rule_no_longer_applies_is_closed(app: Application) -> laravel::Result<()> {
    let server = server_with_only(&app, rule_above(50.0)).await?;
    evaluate(&server, &[("cpu.usage", 80.0)]).await?;

    create!(AlertRule::factory() { scope: Scope::server(server.id), is_enabled: false }).await?;
    evaluate(&server, &[("cpu.usage", 80.0)]).await?;

    assert_eq!(Problem::query().sole().await?.state, ProblemState::Resolved);

    Ok(())
}

#[laravel::test]
async fn monitors_follow_their_own_rules_only(app: Application) -> laravel::Result<()> {
    server_with_only(&app, rule_above(50.0)).await?;
    create!(AlertRule::factory() {
        name: "Sonde en échec",
        metric: "probe.up",
        operator: AlertOperator::Below,
        threshold: 1.0,
    })
    .await?;
    let monitor = create!(Monitor::factory() { last_error: "Le site a répondu 500." }).await?;

    evaluate(&monitor, &[("probe.up", 0.0), ("cpu.usage", 99.0)]).await?;

    let problems = open_problems(&monitor).await?;
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].detail.as_deref(), Some("Le site a répondu 500."));

    Ok(())
}

#[laravel::test]
async fn an_alert_is_sent_once_and_so_is_its_resolution(app: Application) -> laravel::Result<()> {
    let http = client::fake();
    NotificationChannel::factory().create().await?;
    let server = server_with_only(&app, rule_above(50.0)).await?;

    evaluate_each_minute(&app, &server, &[80.0, 85.0, 20.0, 20.0, 20.0, 20.0]).await?;

    assert_eq!(sent_events(&http), ["problem.opened", "problem.resolved"]);

    Ok(())
}

#[laravel::test]
async fn maintenance_holds_the_alert_back_until_it_ends(app: Application) -> laravel::Result<()> {
    let http = client::fake();
    NotificationChannel::factory().create().await?;
    let mut server = server_with_only(&app, rule_above(50.0)).await?;
    update!(server {
        maintenance_until: laravel::now().timestamp() + 1.hour()
    })
    .await?;

    evaluate(&server, &[("cpu.usage", 80.0)]).await?;
    assert_eq!(open_problems(&server).await?.len(), 1);
    http.assert_nothing_sent();

    app.travel(61.minutes());
    evaluate(&server, &[("cpu.usage", 80.0)]).await?;

    assert_eq!(sent_events(&http), ["problem.opened"]);

    Ok(())
}

#[laravel::test]
async fn a_problem_solved_during_maintenance_is_never_sent(app: Application) -> laravel::Result<()> {
    let http = client::fake();
    NotificationChannel::factory().create().await?;
    let mut server = server_with_only(&app, rule_above(50.0)).await?;
    update!(server {
        maintenance_until: laravel::now().timestamp() + 1.hour()
    })
    .await?;

    evaluate_each_minute(&app, &server, &[80.0, 20.0, 20.0, 20.0]).await?;

    assert_eq!(Problem::query().sole().await?.state, ProblemState::Resolved);
    http.assert_nothing_sent();

    Ok(())
}

#[laravel::test]
async fn the_maintenance_of_a_server_also_silences_its_monitors(app: Application) -> laravel::Result<()> {
    let http = client::fake();
    NotificationChannel::factory().create().await?;
    let mut server = server_with_only(&app, rule_above(500.0).state(|rule, _| rule.metric("probe.latency"))).await?;
    update!(server {
        maintenance_until: laravel::now().timestamp() + 1.hour()
    })
    .await?;
    let monitor = create!(Monitor::factory() { server: &server }).await?;

    evaluate(&monitor, &[("probe.latency", 900.0)]).await?;

    assert_eq!(open_problems(&monitor).await?.len(), 1);
    http.assert_nothing_sent();

    Ok(())
}

#[laravel::test]
async fn an_alert_no_channel_received_is_sent_again_at_the_next_reading(app: Application) -> laravel::Result<()> {
    let http = client::fake().with("*", client::sequence().push(500).push(200));
    NotificationChannel::factory().create().await?;
    let server = server_with_only(&app, rule_above(50.0)).await?;

    evaluate(&server, &[("cpu.usage", 80.0)]).await?;
    assert!(Problem::query().sole().await?.notified_at.is_none());

    evaluate(&server, &[("cpu.usage", 80.0)]).await?;

    assert!(Problem::query().sole().await?.notified_at.is_some());
    http.assert_sent_count(2);

    Ok(())
}

#[laravel::test]
async fn the_narrowest_rule_speaks(app: Application) -> laravel::Result<()> {
    let general = server_with_only(&app, rule_above(50.0)).await?;
    let group = ServerGroup::factory().create().await?;
    let grouped = create!(Server::factory() { server_group_id: group.id }).await?;
    let exception = create!(Server::factory() { server_group_id: group.id }).await?;
    let monitor = create!(Monitor::factory() { server_id: grouped.id }).await?;
    create!(rule_above(70.0) { scope: Scope::group(group.id) }).await?;
    create!(rule_above(90.0) { scope: Scope::server(exception.id) }).await?;
    create!(AlertRule::factory() {
        metric: "probe.latency",
        scope: Scope::group(group.id),
    })
    .await?;

    for (server, silent, loud) in [(&general, 40.0, 60.0), (&grouped, 60.0, 80.0), (&exception, 80.0, 95.0)] {
        evaluate(server, &[("cpu.usage", silent)]).await?;
        assert_eq!(open_problems(server).await?.len(), 0, "at {silent} %");

        evaluate(server, &[("cpu.usage", loud)]).await?;
        assert_eq!(open_problems(server).await?.len(), 1, "at {loud} %");
    }

    // A monitor follows the group of its server.
    evaluate(&monitor, &[("probe.latency", 60.0)]).await?;
    assert_eq!(open_problems(&monitor).await?.len(), 1);

    Ok(())
}
