use std::collections::BTreeMap;

use laravel::model::create;
use laravel::testing::prelude::*;

use app::http::pages::{dashboard, server_page};
use app::models::{
    AvailableUpdate, CommandLog, CustomMetric, Inventory, LoginAccount, MetricSample, OpenPort, Permission, Problem,
    Reading, Readings, Resolution, Role, Server, ServerInfo, User,
};
use app::support::rights::Rights;

#[laravel::test]
async fn guests_cannot_open_a_server(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;

    app.get(page_of(&server)).await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn an_unknown_server_is_not_found(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.get("/servers/999999999").acting_as(&user).await.assert_not_found();

    Ok(())
}

#[laravel::test]
async fn a_connected_server_shows_its_state(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = create!(Server::factory() { name: "web-prod" }).await?;

    app.get(page_of(&server))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_view_is("servers.show")
        .assert_see_text_in_order(&["web-prod", "En ligne", "root@203.0.113.10:22"])
        .assert_see_text_in_order(&["Processeur", "12 %", "4 cœurs", "Mémoire", "25 %", "1,9 Go sur 7,5 Go"])
        .assert_see_text_in_order(&["Disque système", "25 %", "18,6 Go sur 74,5 Go"])
        .assert_see_text_in_order(&[
            "Charge 1 / 5 / 15 min",
            "0,42 / 0,36 / 0,30",
            "Allumé depuis",
            "1 j 0 h",
        ])
        .assert_see_text_in_order(&["Système", "Ubuntu 24.04.1 LTS", "Noyau", "6.8.0-45-generic x86_64"])
        .assert_see("Lecture des processus…")
        .assert_dont_see("Swap")
        .assert_dont_see("hx-swap-oob");

    Ok(())
}

#[laravel::test]
async fn details_appear_once_the_server_reports_them(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let metrics: Readings = [
        ("swap.total", 2_147_483_648.0),
        ("swap.used", 1_073_741_824.0),
        ("swap.used_percent", 50.0),
        ("docker.running", 3.0),
        ("docker.stopped", 1.0),
        ("updates.pending", 12.0),
        ("updates.security", 2.0),
        ("tcp.established", 48.0),
        ("system.temperature", 51.0),
    ]
    .map(|(key, value)| (key.to_owned(), value))
    .into();
    let server = create!(Server::factory() { metrics }).await?;

    app.get(page_of(&server))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text_in_order(&["Swap", "50 %", "1,0 Go sur 2,0 Go"])
        .assert_see_text_in_order(&["Connexions TCP", "48", "Conteneurs en marche", "3 sur 4"])
        .assert_see_text_in_order(&["Mises à jour", "12 dont 2 de sécurité", "Température", "51 °C"]);

    Ok(())
}

#[laravel::test]
async fn an_offline_server_says_why_and_since_when(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().offline().create().await?;

    app.get(page_of(&server))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text("Connection timed out Les chiffres affichés datent de sa dernière réponse, il y a 1 h.");

    Ok(())
}

#[laravel::test]
async fn only_the_open_problems_of_the_server_are_shown(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let other = Server::factory().create().await?;
    create!(Problem::factory() { server: &server }).await?;
    create!(Problem::factory().resolved() { server: &server, name: "Ancien problème" }).await?;
    create!(Problem::factory() { server: &other, name: "Problème d'un autre" }).await?;

    app.get(page_of(&server))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text("Processeur chargé.")
        .assert_dont_see_text("Ancien problème")
        .assert_dont_see_text("Problème d'un autre");

    Ok(())
}

#[laravel::test]
async fn a_maintenance_is_announced_until_it_ends(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let until = laravel::now().timestamp() + 4.hours();
    let server = create!(Server::factory() { maintenance_until: until }).await?;

    app.get(page_of(&server))
        .acting_as(&user)
        .await
        .assert_see_text("Alertes suspendues, reprise dans");

    app.travel(5.hours());

    app.get(page_of(&server))
        .acting_as(&user)
        .await
        .assert_dont_see_text("Alertes suspendues");

    Ok(())
}

#[laravel::test]
async fn tabs_depend_on_what_the_server_runs(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let complete = Server::factory().create().await?;
    let minimal = create!(Server::factory() { info: ServerInfo::default() }).await?;

    app.get(format!("{}?tab=services", page_of(&complete)))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text_in_order(&[
            "Aperçu",
            "Métriques",
            "Services",
            "Docker",
            "Terminal",
            "Sécurité",
            "Inventaire",
            "Réglages",
        ])
        .assert_see_html(&format!(
            r#"<a href="http://localhost:8000/servers/{}?tab=services" aria-current="page" class="tab">"#,
            complete.id
        ))
        .assert_see("Lecture des services…")
        .assert_dont_see("Processus les plus gourmands");

    app.get(format!("{}?tab=containers", page_of(&complete)))
        .acting_as(&user)
        .await
        .assert_see("Lecture des conteneurs…");

    for tab in ["services", "containers", "nowhere"] {
        app.get(format!("{}?tab={tab}", page_of(&minimal)))
            .acting_as(&user)
            .await
            .assert_ok()
            .assert_view_has("tab", "overview")
            .assert_dont_see_text("Docker")
            .assert_see("Processus les plus gourmands");
    }

    Ok(())
}

#[laravel::test]
async fn the_metrics_tab_draws_what_was_recorded_and_lists_the_latest_values(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let custom = create!(CustomMetric::factory() { name: "Commandes du jour" }).await?;
    let metrics: Readings = [
        ("cpu.usage".to_owned(), 37.0),
        ("net.in[eth0]".to_owned(), 2048.0),
        ("net.out[eth0]".to_owned(), 1024.0),
        (custom.metric_key(), 17.0),
    ]
    .into();
    let readings: BTreeMap<String, Reading> = metrics
        .iter()
        .map(|(key, value)| (key.clone(), Reading::Value(*value)))
        .collect();
    let server = create!(Server::factory() { metrics }).await?;
    create!(MetricSample::factory() { server: &server, readings }).await?;

    app.get(format!("{}?tab=metrics", page_of(&server)))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text_in_order(&[
            "Processeur",
            "Utilisation",
            "37 %",
            "Réseau",
            "Trafic de eth0",
            "Entrant",
            "2 Ko/s",
            "Sortant",
            "Personnalisées",
            "Commandes du jour",
            "17",
        ])
        .assert_see_text_in_order(&["Dernières valeurs", "cpu.usage", "net.in[eth0]", &custom.metric_key()])
        .assert_see_html(&format!("/servers/{}/metrics/export?range=1h", server.id))
        .assert_see_html("every 60s")
        .assert_dont_see_html("Docker</h2>");

    Ok(())
}

#[laravel::test]
async fn the_metrics_tab_reads_the_summaries_of_a_long_period(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let readings: BTreeMap<String, Reading> =
        [("cpu.usage".to_owned(), Reading::Summary(10.0, 44.0, 80.0, 1440))].into();
    create!(MetricSample::factory() {
        server: &server,
        resolution: Resolution::Day.seconds(),
        recorded_at: laravel::now().timestamp() - (200 * 24).hours(),
        readings,
    })
    .await?;

    app.get(format!("{}?tab=metrics&range=1y", page_of(&server)))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text_in_order(&["Utilisation", "44 %", "maximum 80 %", "Il y a 1 an"])
        .assert_dont_see_html("every 60s");

    Ok(())
}

#[laravel::test]
async fn the_metrics_tab_says_when_nothing_was_recorded(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;

    app.get(format!("{}?tab=metrics", page_of(&server)))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Rien n'a encore été enregistré sur cette période.");

    Ok(())
}

#[laravel::test]
async fn the_inventory_tab_opens_before_and_after_the_first_reading(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let unread = Server::factory().create().await?;
    let read = create!(Server::factory() { inventory: inventory() }).await?;

    app.get(format!("{}?tab=inventory", page_of(&unread)))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Lecture de l'inventaire")
        .assert_see_html(&format!(
            "hx-post=\"http://localhost:8000/servers/{}/inventory\"",
            unread.id
        ));

    app.get(format!("{}?tab=inventory", page_of(&read)))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text_in_order(&[
            "Processeur",
            "AMD EPYC",
            "Cœurs",
            "4",
            "Mémoire",
            "7,5 Go",
            "Machine",
            "QEMU",
        ])
        .assert_see_text_in_order(&[
            "443/tcp",
            "nginx",
            "toutes les adresses",
            "5432/tcp",
            "—",
            "le serveur seulement",
        ])
        .assert_see_text_in_order(&["openssl", "sécurité", "3.0.2"])
        .assert_see_text_in_order(&["deploy", "1000", "/bin/bash"])
        .assert_dont_see("hx-trigger=\"load\"");

    Ok(())
}

#[laravel::test]
async fn an_inventory_that_could_not_be_read_keeps_the_previous_one(_app: Application) -> laravel::Result<()> {
    let server = create!(Server::factory() { inventory: inventory() }).await?;

    let html = server_page::inventory(&server, Some("Impossible de joindre web-1.".into()))
        .render()?
        .into_string();

    assert!(html.contains("Impossible de joindre web-1."));
    assert!(html.contains("AMD EPYC"));

    Ok(())
}

#[laravel::test]
async fn the_history_tab_lists_the_commands_of_the_server_only(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { name: "Ada" }).await?;
    let server = Server::factory().create().await?;
    create!(CommandLog::factory() { server: &server, user: &user, command: "df -h", output: "  " }).await?;
    create!(CommandLog::factory() { server: &server, user_id: None::<i64>, command: "reboot", exit_code: 1 }).await?;
    create!(CommandLog::factory() { command: "ailleurs" }).await?;

    app.get(format!("{}?tab=history", page_of(&server)))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text_in_order(&[
            "reboot",
            "code 1",
            "compte supprimé",
            "df -h",
            "réussie",
            "Ada",
            "Aucune sortie.",
        ])
        .assert_dont_see("ailleurs");

    Ok(())
}

#[laravel::test]
async fn a_checked_server_refreshes_its_page_and_the_layout_around_it(_app: Application) -> laravel::Result<()> {
    let server = Server::factory().offline().create().await?;
    create!(Problem::factory() { server: &server }).await?;

    let rights = Rights::read(Role::ADMIN).await?;
    let overview = server_page::overview(&server, &rights).await?.render()?.into_string();
    let row = dashboard::refreshed_row(&server, &rights)
        .await?
        .render()?
        .into_string();

    for html in [&overview, &row] {
        assert!(html.contains(&format!(r#"id="nav-status-{}""#, server.id)), "{html}");
        assert!(html.contains(r#"id="problem-count""#), "{html}");
        assert!(!html.contains("load delay"), "{html}");
        assert!(!html.contains("<html"), "{html}");
    }

    assert!(overview.contains(r#"id="server-status""#));
    assert_eq!(overview.matches(r#"hx-swap-oob="true""#).count(), 3);
    assert_eq!(row.matches(r#"hx-swap-oob="true""#).count(), 2);

    Ok(())
}

#[laravel::test]
async fn a_pending_server_shows_how_to_connect_it(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = create!(Server::factory().pending() { username: "deploy", last_error: "Clé refusée." }).await?;

    app.get(format!("{}?tab=metrics", page_of(&server)))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_view_is("servers.connect")
        .assert_see(&server.public_key)
        .assert_see("Dernier essai : Clé refusée.")
        .assert_see("Tester la connexion")
        .assert_dont_see("curl -fsSL");

    Ok(())
}

#[laravel::test]
async fn the_terminal_goes_through_sudo_without_root(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let root = Server::factory().create().await?;
    let limited = Server::factory().without_root().create().await?;

    app.get(format!("{}?tab=command", page_of(&root)))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see(&format!("root@{}", root.name))
        .assert_dont_see("sudo -n");

    app.get(format!("{}?tab=command", page_of(&limited)))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("sudo -n apt-get update");

    Ok(())
}

#[laravel::test]
async fn the_settings_tab_never_shows_the_private_key(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let until = laravel::now().timestamp() + 4.hours();
    let server = create!(Server::factory() { maintenance_until: until }).await?;

    let page = app
        .get(format!("{}?tab=settings", page_of(&server)))
        .acting_as(&user)
        .await;

    page.assert_ok()
        .assert_see(server.host_key.as_deref().unwrap())
        .assert_see("Reprendre les alertes")
        .assert_dont_see("test-private-key");

    Ok(())
}

fn page_of(server: &Server) -> String {
    format!("/servers/{}", server.id)
}

fn inventory() -> Inventory {
    let port = |address: &str, port, process: &str| OpenPort {
        protocol: "tcp".into(),
        address: address.into(),
        port,
        process: process.into(),
    };

    Inventory {
        hardware: [("processor", "AMD EPYC"), ("vendor", "QEMU")]
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .into(),
        ports: vec![port("0.0.0.0", 443, "nginx"), port("127.0.0.1", 5432, "")],
        accounts: vec![LoginAccount {
            name: "deploy".into(),
            uid: 1000,
            shell: "/bin/bash".into(),
        }],
        updates: Some(vec![AvailableUpdate {
            name: "openssl".into(),
            current: "3.0.1".into(),
            available: "3.0.2".into(),
            security: true,
        }]),
        ..Inventory::default()
    }
}

#[laravel::test]
async fn the_tabs_of_a_section_share_one_place(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let page = page_of(&server);

    app.get(format!("{page}?tab=firewall"))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html(&format!(
            r#"<a href="http://localhost:8000{page}?tab=security" aria-current="page" class="tab">"#
        ))
        .assert_see_text_in_order(&["Contrôle", "Pare-feu", "Accès SSH", "Lecture du pare-feu…"]);
    // Alone in its section, a tab needs no second row.
    app.get(format!("{page}?tab=metrics"))
        .acting_as(&user)
        .await
        .assert_dont_see("Pare-feu");

    // A role that only reads the history opens the section there.
    let role = Role::factory()
        .allowing(&[Permission::ReadCommandHistory])
        .create()
        .await?;
    let reader = User::factory().with_role(&role).create().await?;
    app.get(format!("{page}?tab=terminal"))
        .acting_as(&reader)
        .await
        .assert_ok()
        .assert_view_has("tab", "history")
        .assert_dont_see("tab=command");

    Ok(())
}
