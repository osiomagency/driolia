use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use laravel::db;
use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{CommandLog, MetricSample, Monitor, Problem, Resolution, Server, ServerInfo, Severity, User};
use app::support::fleet_summary::FleetSummary;

#[laravel::test]
async fn an_empty_panel_explains_how_to_connect_a_first_server(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.get("/")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Connecte ton premier serveur")
        .assert_see("Aucun serveur ajouté.")
        .assert_dont_see("À surveiller");

    Ok(())
}

#[laravel::test]
async fn totals_add_up_only_the_servers_that_answer(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    Server::factory().count(2).create().await?;
    Server::factory().offline().create().await?;
    Server::factory().pending().create().await?;

    app.get("/")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text_in_order(&["Serveurs en ligne", "2 sur 4", "1 hors ligne, 1 en attente"])
        .assert_see_text_in_order(&["Processeur", "12 %", "8 cœurs au total"])
        .assert_see_text_in_order(&["Mémoire", "25 %", "3,7 Go sur 14,9 Go"])
        .assert_view_has("summary.online", 2)
        .assert_view_has("summary.cores", 8);

    Ok(())
}

#[laravel::test]
async fn the_cpu_total_weighs_each_server_by_its_cores(_app: Application) -> laravel::Result<()> {
    let mut servers = Vec::new();

    for (cores, usage) in [(1, 100.0), (3, 0.0)] {
        let mut server = Server::factory().create().await?;
        server.info = Some(ServerInfo {
            cores,
            ..ServerInfo::default()
        });
        server.metrics.insert("cpu.usage".into(), usage);
        servers.push(server);
    }

    assert_eq!(FleetSummary::of(&servers).cpu_percent, 25);

    Ok(())
}

#[laravel::test]
async fn servers_are_listed_with_their_state_and_their_names_are_escaped(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let online = create!(Server::factory() { name: "web-prod", port: 2222 }).await?;
    create!(Server::factory().offline() { name: "web-vieux" }).await?;
    create!(Server::factory().pending() { name: "<script>alert(1)</script>", host: None::<String> }).await?;

    app.get("/")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text_in_order(&[
            "web-prod",
            "203.0.113.10:2222",
            "Processeur",
            "12 %",
            "Mémoire",
            "25 %",
            "1 j 0 h",
        ])
        .assert_see_text("Hors ligne, dernière réponse il y a 1 h")
        .assert_see_text("adresse à détecter")
        .assert_see_text("Terminer la connexion")
        .assert_see_html(&format!(
            "hx-post=\"http://localhost:8000/servers/{}/check\"",
            online.id
        ))
        .assert_dont_see_html("<script>alert(1)</script>");

    Ok(())
}

#[laravel::test]
async fn only_servers_with_old_figures_are_read_again_at_once(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    Server::factory().create().await?;
    Server::factory().pending().create().await?;

    app.get("/").acting_as(&user).await.assert_dont_see("load delay:150ms");

    app.travel(1.minute());

    let page = app.get("/").acting_as(&user).await.text();

    assert_eq!(page.matches("load delay:150ms").count(), 1);

    Ok(())
}

#[laravel::test]
async fn the_last_hour_of_each_server_is_drawn(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let measured = create!(Server::factory() { name: "a-mesure" }).await?;
    create!(Server::factory() { name: "b-neuf" }).await?;
    create!(MetricSample::factory() { server: &measured }).await?;

    let page = app.get("/").acting_as(&user).await.text();
    let (first, second) = page.split_once("Processeur de b-neuf sur la dernière heure").unwrap();

    assert!(first.contains("Processeur de a-mesure sur la dernière heure"));
    assert!(first.contains("fill-none stroke-accent"));
    assert!(!second.contains("fill-none stroke-accent"));

    Ok(())
}

#[laravel::test]
async fn the_load_of_the_fleet_is_drawn_over_the_last_day(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let servers = [Server::factory().create().await?, Server::factory().create().await?];

    for quarter in 1..=4 {
        for server in &servers {
            create!(MetricSample::factory() {
                server: server,
                resolution: Resolution::Quarter.seconds(),
                recorded_at: laravel::now().timestamp() - (quarter * 15).minutes(),
            })
            .await?;
        }
    }

    app.get("/")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html("Processeur du parc, sur 24 h")
        .assert_view_has("load.range", "24h")
        .assert_view_has("load.chart.lines.0.summary.average", 12.0);

    Ok(())
}

#[laravel::test]
async fn a_young_panel_draws_the_last_hour_of_the_fleet(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;

    app.get("/")
        .acting_as(&user)
        .await
        .assert_see("La courbe se remplit minute après minute.");

    create!(MetricSample::factory() { server: &server }).await?;

    app.get("/")
        .acting_as(&user)
        .await
        .assert_see_html("Processeur du parc, sur 1 h")
        .assert_dont_see("La courbe se remplit minute après minute.");

    Ok(())
}

#[laravel::test]
async fn servers_without_a_problem_need_no_attention(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    Server::factory().create().await?;

    app.get("/")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see("À surveiller");

    Ok(())
}

#[laravel::test]
async fn open_problems_are_listed_the_most_serious_first(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let busy = create!(Server::factory() { name: "a-charge" }).await?;
    let down = create!(Server::factory().offline() { name: "b-panne" }).await?;
    let site = create!(Monitor::factory() { name: "c-site" }).await?;
    create!(Problem::factory() { server: &busy }).await?;
    create!(Problem::factory() {
        server: &down,
        name: "Serveur injoignable",
        metric_key: "up",
        severity: Severity::Critical,
        detail: "Connection timed out",
    })
    .await?;
    create!(Problem::factory() { monitor: &site, name: "Réponse lente", severity: Severity::Info }).await?;
    create!(Problem::factory().resolved() { server: &busy, name: "Ancien problème" }).await?;

    app.get("/")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text_in_order(&[
            "À surveiller",
            "b-panne",
            "Serveur injoignable.",
            "Connection timed out",
            "a-charge",
            "Processeur chargé.",
            "Processeur utilisé : 80 % (seuil : 50 %).",
            "c-site",
            "Réponse lente.",
        ])
        .assert_dont_see("Ancien problème");

    Ok(())
}

#[laravel::test]
async fn recent_activity_shows_the_latest_commands_of_every_server(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let web = create!(Server::factory() { name: "web-1" }).await?;
    let database = create!(Server::factory() { name: "db-1" }).await?;
    create!(CommandLog::factory() { server: &web, command: "systemctl restart nginx" }).await?;
    create!(CommandLog::factory() { server: &database, command: "df -h", exit_code: 3 }).await?;

    app.get("/")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text_in_order(&[
            "Activité récente",
            "db-1",
            "df -h",
            "code 3",
            "web-1",
            "systemctl restart nginx",
            "réussie",
        ]);

    Ok(())
}

#[laravel::test]
async fn more_servers_do_not_need_more_queries(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let queries = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&queries);
    db::listen(move |_| {
        counter.fetch_add(1, Ordering::Relaxed);
    });

    let mut counts = Vec::new();

    for _ in 0..2 {
        for _ in 0..3 {
            let server = Server::factory().create().await?;
            create!(MetricSample::factory() { server: &server }).await?;
            create!(Problem::factory() { server: &server }).await?;
            create!(CommandLog::factory() { server: &server, user: &user }).await?;
        }

        queries.store(0, Ordering::Relaxed);
        app.get("/").acting_as(&user).await.assert_ok();
        counts.push(queries.load(Ordering::Relaxed));
    }

    assert!(counts[0] > 0);
    assert_eq!(counts[0], counts[1]);

    Ok(())
}
