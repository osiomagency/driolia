//! The dashboards that people make for themselves.

use std::collections::BTreeMap;

use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::time::ToSpan;
use serde_json::json;

use app::models::{
    AlertOperator, Calculation, Combine, Dashboard, DashboardPanel, MetricSample, Monitor, PanelKind, PanelSettings,
    Problem, Reading, Resolution, Role, Server, ServerGroup, User,
};

type Fields = &'static [(&'static str, &'static str)];

/// A server whose processor was this busy on average during the last quarter-hours.
async fn server_at(name: &str, average: f64) -> laravel::Result<Server> {
    let metrics: BTreeMap<String, f64> = [("cpu.usage".to_owned(), average)].into();
    let server = create!(Server::factory() { name, metrics }).await?;

    for resolution in [Resolution::Minute, Resolution::Quarter] {
        for age in 1..4 {
            let readings: BTreeMap<String, Reading> = [
                (
                    "cpu.usage".to_owned(),
                    Reading::Summary(average - 5.0, average, average + 5.0, 1),
                ),
                ("memory.used".to_owned(), Reading::Value(1024.0)),
                ("disk.used_percent[/]".to_owned(), Reading::Value(40.0)),
                ("disk.used_percent[/data]".to_owned(), Reading::Value(85.0)),
            ]
            .into();

            create!(MetricSample::factory() {
                server: &server,
                resolution: resolution.seconds(),
                recorded_at: laravel::now().timestamp() - (age * resolution.seconds()).seconds(),
                readings,
            })
            .await?;
        }
    }

    Ok(server)
}

fn showing(metric: &str) -> PanelSettings {
    PanelSettings {
        metrics: vec![metric.to_owned()],
        ..PanelSettings::default()
    }
}

async fn panels_of(dashboard: &Dashboard) -> laravel::Result<Vec<DashboardPanel>> {
    DashboardPanel::query()
        .filter(DashboardPanel::dashboard_id.eq(dashboard.id))
        .order_by(DashboardPanel::y)
        .order_by(DashboardPanel::x)
        .get()
        .await
}

#[laravel::test]
async fn guests_cannot_see_the_dashboards(app: Application) -> laravel::Result<()> {
    let dashboard = Dashboard::factory().shared().create().await?;

    app.get("/dashboards").await.assert_redirect_to("/login");
    app.get(format!("/dashboards/{}", dashboard.id))
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn every_template_makes_a_dashboard_that_opens(app: Application) -> laravel::Result<()> {
    let user = User::factory().viewer().create().await?;
    server_at("web-1", 30.0).await?;
    Monitor::factory().create().await?;

    for (template, count) in [("fleet", 9), ("server", 8), ("monitors", 4), ("empty", 0)] {
        app.post("/dashboards")
            .acting_as(&user)
            .form([("name", template), ("template", template)])
            .await
            .assert_session_has("status", format!("Tableau « {template} » créé."));

        let dashboard = Dashboard::first_where(Dashboard::name.eq(template)).await?.unwrap();
        assert_eq!(dashboard.user_id, Some(user.id));
        assert!(!dashboard.is_shared);
        let panels = panels_of(&dashboard).await?;
        assert_eq!(panels.len(), count, "{template}");

        // The places of the templates are those that the grid itself would give.
        let cells: Vec<_> = panels.iter().map(DashboardPanel::cell).collect();
        assert_eq!(app::support::grid::arrange(&cells), cells, "{template}");

        for query in ["", "?edit=1", "?range=1h", "?range=1y"] {
            app.get(format!("/dashboards/{}{query}", dashboard.id))
                .acting_as(&user)
                .await
                .assert_ok();
        }
    }

    app.get("/dashboards")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&["empty", "fleet", "9 panneaux", "monitors", "server"]);

    Ok(())
}

#[laravel::test]
async fn a_dashboard_needs_a_name(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.post("/dashboards")
        .acting_as(&user)
        .form([("name", ""), ("template", "fleet")])
        .await
        .assert_invalid_messages(&[("name", "Donne un nom à ce tableau.")]);

    app.assert_database_count("dashboards", 0).await;

    Ok(())
}

#[laravel::test]
async fn a_private_dashboard_only_exists_for_its_author(app: Application) -> laravel::Result<()> {
    let author = User::factory().viewer().create().await?;
    let admin = User::factory().create().await?;
    let dashboard = create!(Dashboard::factory() { user_id: author.id, name: "Secret" }).await?;
    let panel = create!(DashboardPanel::factory() { dashboard_id: dashboard.id }).await?;
    let page = format!("/dashboards/{}", dashboard.id);

    app.get(&page).acting_as(&author).await.assert_ok().assert_see("Secret");
    app.get("/dashboards")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_dont_see("Secret");

    for path in [page.clone(), format!("{page}/edit"), format!("{page}/panels/create")] {
        app.get(path).acting_as(&admin).await.assert_not_found();
    }

    app.post(format!("{page}/copy"))
        .acting_as(&admin)
        .await
        .assert_not_found();
    app.delete(&page).acting_as(&admin).await.assert_not_found();
    app.delete(format!("{page}/panels/{}", panel.id))
        .acting_as(&admin)
        .await
        .assert_not_found();

    app.assert_database_count("dashboard_panels", 1).await;

    Ok(())
}

#[laravel::test]
async fn a_shared_dashboard_is_changed_by_its_author_and_the_administrators(app: Application) -> laravel::Result<()> {
    let author = create!(User::factory().viewer() { name: "Camille" }).await?;
    let reader = User::factory().viewer().create().await?;
    let admin = User::factory().create().await?;
    let dashboard = create!(Dashboard::factory().shared() { user_id: author.id, name: "Production" }).await?;
    let panel = create!(DashboardPanel::factory() { dashboard_id: dashboard.id }).await?;
    let page = format!("/dashboards/{}", dashboard.id);

    app.get("/dashboards")
        .acting_as(&reader)
        .await
        .assert_ok()
        .assert_see_in_order(&["Partagés avec toi", "Production", "par Camille"]);
    app.get(format!("{page}?edit=1"))
        .acting_as(&reader)
        .await
        .assert_ok()
        .assert_see("Dupliquer")
        .assert_dont_see("Terminer");

    for path in [format!("{page}/edit"), format!("{page}/panels/{}/edit", panel.id)] {
        app.get(path).acting_as(&reader).await.assert_forbidden();
    }

    app.put(format!("{page}/layout"))
        .acting_as(&reader)
        .json(json!([]))
        .await
        .assert_forbidden();
    app.delete(&page).acting_as(&reader).await.assert_forbidden();

    app.get(format!("{page}?edit=1"))
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("Terminer");
    // It would vanish for everybody but an author who did not ask for it.
    app.put(&page)
        .acting_as(&admin)
        .form([("name", "Production"), ("range", "7d")])
        .await
        .assert_forbidden();
    app.put(&page)
        .acting_as(&admin)
        .form([("name", "Prod"), ("range", "7d"), ("is_shared", "1")])
        .await
        .assert_redirect_to(&page);

    let dashboard = Dashboard::find_or_fail(dashboard.id).await?;
    assert_eq!((dashboard.name.as_str(), dashboard.range.as_str()), ("Prod", "7d"));

    Ok(())
}

#[laravel::test]
async fn a_copy_belongs_to_who_made_it(app: Application) -> laravel::Result<()> {
    let reader = User::factory().viewer().create().await?;
    let dashboard = create!(Dashboard::factory().shared() { name: "Production" }).await?;
    create!(DashboardPanel::factory() { dashboard_id: dashboard.id, title: "Charge", x: 3 }).await?;

    app.post(format!("/dashboards/{}/copy", dashboard.id))
        .acting_as(&reader)
        .await
        .assert_session_has("status", "Voici ta copie. Toi seul la vois.");

    let copy = Dashboard::first_where(Dashboard::user_id.eq(reader.id)).await?.unwrap();
    assert_eq!(copy.name, "Copie de Production");
    assert!(!copy.is_shared);
    let panels = panels_of(&copy).await?;
    assert_eq!((panels[0].title.as_deref(), panels[0].x), (Some("Charge"), 3));

    Ok(())
}

#[laravel::test]
async fn a_shared_dashboard_only_draws_the_servers_of_the_role(app: Application) -> laravel::Result<()> {
    let group = ServerGroup::factory().create().await?;
    let inside = server_at("dedans", 20.0).await?;
    let outside = server_at("dehors", 60.0).await?;
    let mut moved = inside.clone();
    laravel::model::update!(moved {
        server_group_id: group.id
    })
    .await?;
    create!(Problem::factory() { server: &outside }).await?;

    let role = create!(Role::factory() { is_limited: true }).await?;
    role.server_groups().attach([group.id]).await?;
    let limited = User::factory().with_role(&role).create().await?;
    let dashboard = Dashboard::factory().shared().create().await?;

    for (index, kind) in PanelKind::ALL.into_iter().enumerate() {
        create!(DashboardPanel::factory() {
            dashboard_id: dashboard.id,
            kind,
            title: "Panneau",
            y: index as i64 * 4,
        })
        .await?;
    }

    // Whatever the panel says, or the address asks for.
    create!(DashboardPanel::factory() {
        dashboard_id: dashboard.id,
        kind: PanelKind::Bars,
        settings: (PanelSettings {
            scope: Some(format!("server:{}", outside.id)),
            ..showing("cpu.usage")
        }),
        y: 100,
    })
    .await?;

    for scope in ["all".to_owned(), format!("server:{}", outside.id)] {
        app.get(format!("/dashboards/{}?scope={scope}", dashboard.id))
            .acting_as(&limited)
            .await
            .assert_ok()
            .assert_dont_see("dehors")
            .assert_dont_see("60 %");
    }

    app.get(format!("/dashboards/{}", dashboard.id))
        .acting_as(&limited)
        .await
        .assert_see("dedans")
        .assert_see("20 %")
        .assert_see("Aucun problème en cours");

    Ok(())
}

#[laravel::test]
async fn panels_follow_the_choice_at_the_top_unless_they_have_their_own(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let quiet = server_at("calme", 10.0).await?;
    let busy = server_at("charge", 90.0).await?;
    let dashboard = create!(Dashboard::factory() { user_id: user.id }).await?;
    let average = PanelSettings {
        combine: Combine::Average,
        warn_at: Some(80.0),
        ..showing("cpu.usage")
    };
    create!(DashboardPanel::factory() {
        dashboard_id: dashboard.id,
        kind: PanelKind::Stat,
        settings: average.clone(),
    })
    .await?;
    create!(DashboardPanel::factory() {
        dashboard_id: dashboard.id,
        kind: PanelKind::Stat,
        settings: (PanelSettings {
            scope: Some(format!("server:{}", busy.id)),
            ..average
        }),
        y: 4,
    })
    .await?;
    let page = format!("/dashboards/{}", dashboard.id);

    app.get(&page).acting_as(&user).await.assert_ok().assert_see_in_order(&[
        "Processeur utilisé",
        "50 %",
        "Moyenne de 2 serveurs",
        "Processeur utilisé, charge",
        "text-warn",
        "90 %",
    ]);
    app.get(format!("{page}?scope=server:{}", quiet.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&["10 %", "calme", "90 %", "charge"])
        .assert_dont_see("Moyenne de");

    Ok(())
}

#[laravel::test]
async fn a_server_that_is_down_has_no_current_value(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    server_at("vivant", 10.0).await?;
    server_at("debout", 30.0).await?;
    let mut down = server_at("perdu", 90.0).await?;
    laravel::model::update!(down {
        status: app::models::ServerStatus::Offline
    })
    .await?;
    let dashboard = create!(Dashboard::factory() { user_id: user.id }).await?;

    for (kind, metric) in [
        (PanelKind::Stat, "cpu.usage"),
        (PanelKind::Bars, "cpu.usage"),
        (PanelKind::Table, "up"),
    ] {
        create!(DashboardPanel::factory() { dashboard_id: dashboard.id, kind, settings: showing(metric) }).await?;
    }

    app.get(format!("/dashboards/{}", dashboard.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&["20 %", "Moyenne de 2 serveurs", "10 %"])
        .assert_dont_see("90 %");

    Ok(())
}

#[laravel::test]
async fn a_part_of_a_chart_opens_as_a_period_of_its_own(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    server_at("web-1", 30.0).await?;
    let dashboard = create!(Dashboard::factory() { user_id: user.id }).await?;
    create!(DashboardPanel::factory() { dashboard_id: dashboard.id }).await?;
    let page = format!("/dashboards/{}", dashboard.id);
    let now = laravel::now().timestamp().as_second();

    app.get(&page)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Il y a 24 h")
        .assert_see_html(r#"hx-trigger="every 60s""#);
    app.get(format!("{page}?from={}&to={}", now - 1_800, now - 600))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Quitter le zoom")
        .assert_dont_see("Il y a 24 h")
        // The past does not change.
        .assert_dont_see("every 60s");

    // Dates that make no sense still open the page.
    for (from, to) in [(now, 0), (i64::MIN, i64::MAX), (-5, -10)] {
        app.get(format!("{page}?from={from}&to={to}"))
            .acting_as(&user)
            .await
            .assert_ok();
    }

    Ok(())
}

#[laravel::test]
async fn a_panel_is_added_changed_copied_and_removed(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    server_at("web-1", 30.0).await?;
    let dashboard = create!(Dashboard::factory() { user_id: user.id }).await?;
    create!(DashboardPanel::factory() { dashboard_id: dashboard.id, title: "Premier" }).await?;
    let page = format!("/dashboards/{}", dashboard.id);

    app.get(format!("{page}/panels/create"))
        .acting_as(&user)
        .await
        .assert_ok();
    app.post(format!("{page}/panels"))
        .acting_as(&user)
        .form([
            ("kind", "gauge"),
            ("title", ""),
            ("metric", "disk.used_percent"),
            ("scope", "all"),
            ("instance", "/data"),
            ("combine", "highest"),
            ("calculation", "average"),
            ("worse", "above"),
            ("warn_at", "80"),
            ("bad_at", "92,5"),
            ("maximum", ""),
            // Left over from another kind.
            ("text", "Bonjour"),
        ])
        .await
        .assert_valid(&[]);

    let panel = DashboardPanel::first_where(DashboardPanel::kind.eq(PanelKind::Gauge))
        .await?
        .unwrap();
    assert_eq!((panel.x, panel.y, panel.width, panel.height), (6, 0, 3, 3));
    assert_eq!(panel.title, None);
    assert_eq!(
        panel.settings,
        PanelSettings {
            scope: Some("all".to_owned()),
            instance: Some("/data".to_owned()),
            combine: Combine::Highest,
            calculation: Calculation::Average,
            worse: Some(AlertOperator::Above),
            warn_at: Some(80.0),
            bad_at: Some(92.5),
            ..showing("disk.used_percent")
        }
    );
    app.get(&page)
        .acting_as(&user)
        .await
        .assert_see("Espace disque utilisé")
        .assert_see("85 %")
        .assert_see("web-1 /data, moyenne sur 24 h");

    app.get(format!("{page}/panels/{}/edit", panel.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html(r#"value="92.5""#);
    app.post(format!("{page}/panels/{}/copy", panel.id))
        .acting_as(&user)
        .await;
    assert_eq!(panels_of(&dashboard).await?.len(), 3);

    app.put(format!("{page}/panels/{}", panel.id))
        .acting_as(&user)
        .form([("kind", "text"), ("text", "Sauvegardes : <b>chaque nuit</b>")])
        .await
        .assert_valid(&[]);
    app.get(&page)
        .acting_as(&user)
        .await
        .assert_see("Sauvegardes : <b>chaque nuit</b>")
        .assert_dont_see_html("<b>chaque nuit</b>");

    let first = &panels_of(&dashboard).await?[0];
    app.delete(format!("{page}/panels/{}", first.id))
        .acting_as(&user)
        .await
        .assert_session_has("status", "Panneau supprimé.");
    assert_eq!(panels_of(&dashboard).await?.len(), 2);

    Ok(())
}

#[laravel::test]
async fn a_panel_that_cannot_be_drawn_is_refused(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let dashboard = create!(Dashboard::factory() { user_id: user.id }).await?;
    let page = format!("/dashboards/{}", dashboard.id);
    let cases: [(Fields, &str, &str); 9] = [
        (&[("kind", "chart")], "metric", "Choisis une métrique dans la liste."),
        (
            &[("kind", "chart"), ("metric", "rien")],
            "metric",
            "Choisis une métrique dans la liste.",
        ),
        (
            &[
                ("kind", "chart"),
                ("metric", "cpu.usage"),
                ("second_metric", "memory.used"),
            ],
            "second_metric",
            "Choisis une métrique dans la même unité que la première (%).",
        ),
        (
            &[
                ("kind", "table"),
                ("metric", "cpu.usage"),
                ("third_metric", "probe.latency"),
            ],
            "third_metric",
            "Les métriques des sondes et celles des serveurs vont dans deux panneaux.",
        ),
        (
            &[("kind", "stat"), ("metric", "cpu.usage"), ("scope", "server:999999")],
            "scope",
            "Ce serveur ou ce groupe n'existe plus.",
        ),
        (
            &[("kind", "stat"), ("metric", "probe.up"), ("monitor_id", "999999")],
            "monitor_id",
            "Cette sonde n'existe plus.",
        ),
        (
            &[("kind", "stat"), ("metric", "cpu.usage"), ("warn_at", "beaucoup")],
            "warn_at",
            "Écris un nombre, ou laisse vide.",
        ),
        (
            &[
                ("kind", "stat"),
                ("metric", "cpu.usage"),
                ("warn_at", "90"),
                ("bad_at", "80"),
            ],
            "bad_at",
            "Le seuil rouge doit être au-dessus du seuil orange.",
        ),
        (
            &[("kind", "text"), ("text", "  ")],
            "text",
            "Écris le texte de la note.",
        ),
    ];

    for (fields, name, message) in cases {
        app.post(format!("{page}/panels"))
            .acting_as(&user)
            .form(fields)
            .await
            .assert_invalid_messages(&[(name, message)]);
        // The preview says it in place of the panel.
        app.post(format!("{page}/panels/preview"))
            .acting_as(&user)
            .form(fields)
            .await
            .assert_ok()
            .assert_see(message);
    }

    app.assert_database_count("dashboard_panels", 0).await;

    Ok(())
}

#[laravel::test]
async fn the_preview_draws_the_form_without_saving_it(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    server_at("web-1", 30.0).await?;
    let dashboard = create!(Dashboard::factory() { user_id: user.id }).await?;

    app.post(format!("/dashboards/{}/panels/preview", dashboard.id))
        .acting_as(&user)
        .form([("kind", "chart"), ("metric", "cpu.usage"), ("shows_legend", "1")])
        .await
        .assert_ok()
        .assert_see("Processeur utilisé")
        .assert_see("web-1")
        .assert_see_html("data-chart=");

    app.assert_database_count("dashboard_panels", 0).await;

    Ok(())
}

#[laravel::test]
async fn panels_stay_where_they_are_dropped(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let dashboard = create!(Dashboard::factory() { user_id: user.id }).await?;
    let first = create!(DashboardPanel::factory() { dashboard_id: dashboard.id }).await?;
    let second = create!(DashboardPanel::factory() { dashboard_id: dashboard.id, x: 6 }).await?;
    let elsewhere = create!(DashboardPanel::factory() { x: 1 }).await?;
    let place = |panel: &DashboardPanel, x: i64, y: i64, width: i64, height: i64| json!({ "id": panel.id, "x": x, "y": y, "width": width, "height": height });

    app.put(format!("/dashboards/{}/layout", dashboard.id))
        .acting_as(&user)
        .json(json!([
            place(&second, 0, 0, 12, 3),
            // Over the other one, too large, and far below.
            place(&first, 9, 2, 90, 5),
            place(&elsewhere, 0, 0, 2, 2),
        ]))
        .await
        .assert_no_content();

    let cells: Vec<_> = panels_of(&dashboard)
        .await?
        .iter()
        .map(|panel| (panel.id, panel.x, panel.y, panel.width, panel.height))
        .collect();
    assert_eq!(cells, [(second.id, 0, 0, 12, 3), (first.id, 0, 3, 12, 5)]);
    assert_eq!(DashboardPanel::find_or_fail(elsewhere.id).await?.x, 1);

    Ok(())
}

#[laravel::test]
async fn a_panel_is_only_reached_through_its_own_dashboard(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let own = create!(Dashboard::factory() { user_id: user.id }).await?;
    let foreign = DashboardPanel::factory().create().await?;
    let path = format!("/dashboards/{}/panels/{}", own.id, foreign.id);

    app.get(format!("{path}/edit"))
        .acting_as(&user)
        .await
        .assert_not_found();
    app.post(format!("{path}/copy"))
        .acting_as(&user)
        .await
        .assert_not_found();
    app.delete(&path).acting_as(&user).await.assert_not_found();

    app.assert_database_count("dashboard_panels", 1).await;

    Ok(())
}

#[laravel::test]
async fn a_full_dashboard_takes_no_more_panels(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let dashboard = create!(Dashboard::factory() { user_id: user.id }).await?;

    for row in 0..DashboardPanel::MAX_PER_DASHBOARD {
        create!(DashboardPanel::factory() { dashboard_id: dashboard.id, y: row as i64 * 4 }).await?;
    }

    app.post(format!("/dashboards/{}/panels", dashboard.id))
        .acting_as(&user)
        .form([("kind", "servers")])
        .await
        .assert_forbidden();
    app.get(format!("/dashboards/{}?edit=1", dashboard.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Ce tableau est plein.")
        .assert_dont_see("Ajouter un panneau");

    Ok(())
}

#[laravel::test]
async fn the_shared_dashboards_outlive_their_author(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let author = User::factory().create().await?;
    create!(Dashboard::factory() { user_id: author.id, name: "Privé" }).await?;
    create!(Dashboard::factory().shared() { user_id: author.id, name: "Production" }).await?;

    app.delete(format!("/users/{}", author.id)).acting_as(&admin).await;

    app.assert_database_count("dashboards", 1).await;
    app.get("/dashboards")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see_in_order(&["Production", "par un ancien compte"]);

    Ok(())
}

#[laravel::test]
async fn the_servers_of_a_dashboard_are_kept(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let quiet = server_at("calme", 10.0).await?;
    let busy = server_at("charge", 90.0).await?;
    server_at("ailleurs", 50.0).await?;
    let dashboard = create!(Dashboard::factory() { user_id: user.id }).await?;
    create!(DashboardPanel::factory() { dashboard_id: dashboard.id, kind: PanelKind::Bars }).await?;
    let page = format!("/dashboards/{}", dashboard.id);
    let both = format!("server:{},server:{}", quiet.id, busy.id);

    app.get(format!("{page}?scope={both}"))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("90 %")
        .assert_dont_see("50 %")
        .assert_see("Garder ce choix");
    app.put(format!("{page}/scope"))
        .acting_as(&user)
        .form([("scope", both.as_str())])
        .await
        .assert_session_has("status", "Ce tableau s'ouvrira sur ces serveurs.");
    app.get(&page)
        .acting_as(&user)
        .await
        .assert_see("10 %")
        .assert_see("90 %")
        .assert_dont_see("50 %")
        .assert_dont_see("Garder ce choix");

    for scope in ["", "server:999999"] {
        app.put(format!("{page}/scope"))
            .acting_as(&user)
            .form([("scope", scope)])
            .await
            .assert_invalid(&["scope"]);
    }

    app.put(format!("{page}/scope"))
        .acting_as(&User::factory().create().await?)
        .form([("scope", "all")])
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test]
async fn several_panels_change_servers_at_once(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let old = server_at("ancien", 10.0).await?;
    let new = server_at("nouveau", 90.0).await?;
    let dashboard = create!(Dashboard::factory() { user_id: user.id }).await?;
    let own = |settings: PanelSettings| PanelSettings {
        scope: Some(format!("server:{}", old.id)),
        ..settings
    };
    let mut panels = Vec::new();

    for (index, metric) in ["cpu.usage", "memory.used_percent", "cpu.usage"]
        .into_iter()
        .enumerate()
    {
        panels.push(
            create!(DashboardPanel::factory() {
                dashboard_id: dashboard.id,
                settings: own(showing(metric)),
                y: index as i64 * 4,
            })
            .await?,
        );
    }

    let elsewhere = create!(DashboardPanel::factory() { settings: own(showing("cpu.usage")) }).await?;
    let url = format!("/dashboards/{}/panel-scopes", dashboard.id);
    let scopes = async || -> laravel::Result<Vec<Option<String>>> {
        Ok(DashboardPanel::query()
            .order_by(DashboardPanel::id)
            .get()
            .await?
            .into_iter()
            .map(|panel| panel.settings.scope)
            .collect())
    };
    let before = own(PanelSettings::default()).scope;
    let after = Some(format!("server:{},server:{}", old.id, new.id));

    app.put(&url)
        .acting_as(&user)
        .form([
            ("panel_scope", after.clone().unwrap()),
            ("panels[]", panels[0].id.to_string()),
            ("panels[]", panels[1].id.to_string()),
            ("panels[]", elsewhere.id.to_string()),
        ])
        .await
        .assert_session_has("status", "2 panneaux changés.");
    assert_eq!(scopes().await?, [after.clone(), after, before.clone(), before.clone()]);

    let everyone = panels.iter().map(|panel| ("panels[]", panel.id.to_string()));
    app.put(&url)
        .acting_as(&user)
        .form(
            [("panel_scope", "dashboard".to_owned())]
                .into_iter()
                .chain(everyone)
                .collect::<Vec<_>>(),
        )
        .await
        .assert_session_has(
            "status",
            "3 panneaux changés : le choix en haut du tableau s'y applique.",
        );
    assert_eq!(scopes().await?, [None, None, None, before]);

    app.put(&url)
        .acting_as(&user)
        .form([("panel_scope", "all")])
        .await
        .assert_invalid(&["panels"]);
    app.put(&url)
        .acting_as(&user)
        .form([("panel_scope", "server:999999"), ("panels[]", "1")])
        .await
        .assert_invalid(&["panel_scope"]);

    Ok(())
}
