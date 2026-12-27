use std::collections::BTreeMap;

use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::time::{Timestamp, ToSpan};

use app::models::{CustomMetric, MetricSample, Reading, Resolution, Server, User};

#[laravel::test]
async fn guests_cannot_see_the_analytics_nor_export_metrics(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;

    app.get("/analytics").await.assert_redirect_to("/login");
    app.get(export_url(&server, "1h")).await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn servers_are_ranked_by_their_average(app: Application) -> laravel::Result<()> {
    server_with(
        "calme",
        &[
            ("up", Reading::Summary(1.0, 1.0, 1.0, 10)),
            ("cpu.usage", Reading::Summary(1.0, 5.0, 20.0, 10)),
        ],
    )
    .await?;
    server_with(
        "charge",
        &[
            ("up", Reading::Summary(0.0, 0.9, 1.0, 10)),
            ("cpu.usage", Reading::Summary(40.0, 70.0, 95.0, 10)),
        ],
    )
    .await?;
    let user = User::factory().create().await?;

    app.get("/analytics")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html("<title>Analyses · ")
        .assert_see_in_order(&[
            "Classement",
            "charge",
            "70 %",
            "40 %",
            "95 %",
            "90 %",
            "calme",
            "5 %",
            "1 %",
            "20 %",
            "100 %",
        ]);

    Ok(())
}

#[laravel::test]
async fn each_disk_is_ranked_on_its_own(app: Application) -> laravel::Result<()> {
    let server = server_with(
        "web-1",
        &[
            ("disk.used_percent[/]", Reading::Summary(30.0, 30.0, 30.0, 1)),
            ("disk.used_percent[/data]", Reading::Summary(80.0, 80.0, 80.0, 1)),
        ],
    )
    .await?;
    let user = User::factory().create().await?;

    app.get("/analytics?metric=disk.used_percent&range=24h")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&["Classement", "web-1 /data", "web-1 /"])
        .assert_see(&format!("/servers/{}?", server.id))
        .assert_see("tab=metrics");

    Ok(())
}

#[laravel::test]
async fn a_chart_shows_six_lines_at_most(app: Application) -> laravel::Result<()> {
    for index in 0..8 {
        let usage = 10.0 + f64::from(index);

        server_with(
            &format!("node-{index}"),
            &[("cpu.usage", Reading::Summary(usage, usage, usage, 1))],
        )
        .await?;
    }

    let user = User::factory().create().await?;
    let response = app.get("/analytics").acting_as(&user).await;

    response
        .assert_ok()
        .assert_see("Processeur utilisé, les 6 plus élevés")
        .assert_see_in_order(&["Classement", "node-7", "node-1", "node-0"]);
    assert_eq!(response.text().matches("title=\"node-").count(), 6);

    Ok(())
}

#[laravel::test]
async fn a_custom_metric_can_be_compared(app: Application) -> laravel::Result<()> {
    let metric = create!(CustomMetric::factory() { name: "File d'attente" }).await?;
    let key = metric.metric_key();
    server_with("web-1", &[(&key, Reading::Summary(3.0, 4.0, 5.0, 1))]).await?;
    let user = User::factory().create().await?;

    app.get(format!("/analytics?metric=custom.value%5B{}%5D&range=6h", metric.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&["File d'attente", "Classement", "web-1"]);

    Ok(())
}

#[laravel::test]
async fn an_unknown_metric_or_range_falls_back_to_the_defaults(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.get("/analytics?metric=%3Cscript%3Ealert&range=x")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see_html("<script>alert")
        .assert_see_html("<option value=\"cpu.usage\" selected>")
        .assert_see_html("<input type=\"hidden\" name=\"range\" value=\"24h\">")
        .assert_see("Aucun serveur n'a enregistré cette métrique sur cette période.");

    Ok(())
}

#[laravel::test]
async fn metrics_are_exported_as_csv(app: Application) -> laravel::Result<()> {
    app.travel_to("2026-05-10T14:20:00Z".parse::<Timestamp>()?);
    let server = create!(Server::factory() { name: "Café web 1" }).await?;
    let other = Server::factory().create().await?;

    sample(&server, Resolution::Minute, 90, &[("cpu.usage", Reading::Value(99.0))]).await?;
    sample(
        &server,
        Resolution::Minute,
        1,
        &[
            ("cpu.usage", Reading::Value(12.5)),
            ("disk.used_percent[/a,\"b]", Reading::Value(40.0)),
        ],
    )
    .await?;
    sample(
        &server,
        Resolution::Minute,
        2,
        &[("system.temperature", Reading::Value(-4.0))],
    )
    .await?;
    sample(&other, Resolution::Minute, 1, &[("cpu.usage", Reading::Value(77.0))]).await?;
    sample(
        &server,
        Resolution::Quarter,
        5,
        &[("cpu.usage", Reading::Summary(1.0, 2.0, 3.0, 4))],
    )
    .await?;
    let user = User::factory().create().await?;

    for range in ["1h", "unknown"] {
        let response = app.get(export_url(&server, range)).acting_as(&user).await;

        response
            .assert_ok()
            .assert_download("cafe-web-1-1h.csv")
            .assert_header("content-type", "text/csv; charset=UTF-8");
        assert_eq!(
            response.text(),
            "recorded_at,cpu.usage,\"disk.used_percent[/a,\"\"b]\",system.temperature\n\
             2026-05-10T14:18:00+00:00,,,-4\n\
             2026-05-10T14:19:00+00:00,12.5,40,\n"
        );
    }

    Ok(())
}

#[laravel::test]
async fn a_long_export_reads_the_averages_of_the_summaries(app: Application) -> laravel::Result<()> {
    app.travel_to("2026-05-10T14:00:00Z".parse::<Timestamp>()?);
    let server = create!(Server::factory() { name: "web" }).await?;
    sample(
        &server,
        Resolution::Quarter,
        60,
        &[("up", Reading::Summary(0.0, 0.75, 1.0, 4))],
    )
    .await?;
    let user = User::factory().create().await?;

    let response = app.get(export_url(&server, "7d")).acting_as(&user).await;

    response.assert_ok().assert_download("web-7d.csv");
    assert_eq!(response.text(), "recorded_at,up\n2026-05-10T13:00:00+00:00,0.75\n");

    Ok(())
}

fn export_url(server: &Server, range: &str) -> String {
    format!("/servers/{}/metrics/export?range={range}", server.id)
}

async fn server_with(name: &str, readings: &[(&str, Reading)]) -> laravel::Result<Server> {
    let server = create!(Server::factory() { name: name }).await?;

    sample(&server, Resolution::Quarter, 60, readings).await?;

    Ok(server)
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
