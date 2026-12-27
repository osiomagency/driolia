use laravel::model::create;
use laravel::testing::prelude::*;

use app::http::handlers::custom_metrics;
use app::models::{AlertRule, CustomMetric, Problem, ProblemState, Server, User};
use app::support::units::Unit;

#[laravel::test]
async fn guests_cannot_see_the_custom_metrics(app: Application) -> laravel::Result<()> {
    app.get("/custom-metrics").await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn a_metric_can_be_added(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.post("/custom-metrics")
        .acting_as(&user)
        .form([
            ("name", "File"),
            ("command", "redis-cli llen queue"),
            ("unit", "count"),
            ("server_id", ""),
        ])
        .await
        .assert_redirect_to_route(custom_metrics::index, ())
        .assert_session_has(
            "status",
            "Métrique « File » ajoutée. Sa première valeur arrive dans la minute.",
        );

    let metric = CustomMetric::query().sole().await?;
    assert_eq!(
        (
            metric.name.as_str(),
            metric.command.as_str(),
            metric.unit,
            metric.server_id
        ),
        ("File", "redis-cli llen queue", Unit::Count, None),
    );
    app.get("/custom-metrics").acting_as(&user).await.assert_see_in_order(&[
        "File",
        "redis-cli llen queue",
        "tous les serveurs",
    ]);

    Ok(())
}

#[laravel::test]
async fn a_metric_needs_a_command_and_a_known_unit(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.post("/custom-metrics")
        .acting_as(&user)
        .form([("name", "File"), ("unit", "count")])
        .await
        .assert_invalid_messages(&[("command", "Indique la commande qui affiche la valeur.")]);
    app.post("/custom-metrics")
        .acting_as(&user)
        .form([("name", "File"), ("command", "date +%s"), ("unit", "pommes")])
        .await
        .assert_invalid_messages(&[("unit", "Choisis une unité.")]);

    app.assert_database_count("custom_metrics", 0).await;

    Ok(())
}

#[laravel::test]
async fn a_metric_can_be_changed(app: Application) -> laravel::Result<()> {
    let server = create!(Server::factory() { name: "web-1" }).await?;
    let mut metric = create!(CustomMetric::factory() { name: "Nom actuel" }).await?;
    let user = User::factory().create().await?;
    let url = format!("/custom-metrics/{}", metric.id);

    app.get(format!("{url}/edit"))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html("value=\"Nom actuel\"")
        .assert_see_html("value=\"redis-cli llen queues:default\"");
    app.put(url)
        .acting_as(&user)
        .form([
            ("name", "Âge"),
            ("command", "echo 1"),
            ("unit", "seconds"),
            ("server_id", &server.id.to_string()),
        ])
        .await
        .assert_redirect_to_route(custom_metrics::index, ())
        .assert_session_has("status", "Métrique « Âge » enregistrée.");

    metric.refresh().await?;
    assert_eq!((metric.unit, metric.server_id), (Unit::Seconds, Some(server.id)));

    Ok(())
}

#[laravel::test]
async fn deleting_a_metric_removes_its_rules_and_closes_their_problems(app: Application) -> laravel::Result<()> {
    let metric = CustomMetric::factory().create().await?;
    let rule = create!(AlertRule::factory() { metric: metric.metric_key() }).await?;
    let other_rule = AlertRule::factory().create().await?;
    let server = Server::factory().create().await?;
    let mut problem = create!(Problem::factory() { alert_rule: &rule, server: &server }).await?;
    let user = User::factory().create().await?;

    app.delete(format!("/custom-metrics/{}", metric.id))
        .acting_as(&user)
        .await
        .assert_redirect_to_route(custom_metrics::index, ())
        .assert_session_has(
            "status",
            "Métrique « Tâches en attente » supprimée, avec ses règles d'alerte.",
        );

    app.assert_model_missing(&metric).await;
    app.assert_model_missing(&rule).await;
    app.assert_model_exists(&other_rule).await;
    problem.refresh().await?;
    assert_eq!(problem.state, ProblemState::Resolved);

    Ok(())
}
