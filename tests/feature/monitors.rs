use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use laravel::http::client;
use laravel::model::{create, update};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

use app::http::handlers::monitors;
use app::models::{
    MetricSample, Monitor, MonitorType, NotificationChannel, Problem, ProblemState, Reading, Resolution, Server,
    ServerStatus, User,
};
use app::monitoring::monitor_checker;

async fn samples_of(monitor: &Monitor) -> laravel::Result<Vec<MetricSample>> {
    MetricSample::query()
        .filter(MetricSample::monitor_id.eq(monitor.id))
        .filter(MetricSample::at_resolution(Resolution::Minute))
        .order_by(MetricSample::id)
        .get()
        .await
}

/// Answers every connection with the same bytes.
async fn listen(answer: impl Into<Arc<str>>) -> laravel::Result<SocketAddr> {
    let answer = answer.into();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let answer = Arc::clone(&answer);

            tokio::spawn(async move {
                let _ = socket.read(&mut [0; 4096]).await;
                let _ = socket.write_all(answer.as_bytes()).await;
            });
        }
    });

    Ok(address)
}

/// A site with a self-signed certificate, valid from 2026-01-01 to 2030-02-01.
async fn listen_with_untrusted_certificate() -> laravel::Result<SocketAddr> {
    let certificate = CertificateDer::from_pem_slice(include_bytes!("../fixtures/self-signed-certificate.pem"))?;
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("../fixtures/self-signed-key.pem"))?;
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;

    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let _ = acceptor.accept(socket).await;
        }
    });

    Ok(address)
}

#[laravel::test]
async fn guest_cannot_add_a_monitor(app: Application) {
    app.post("/monitors")
        .form([("name", "Site"), ("type", "http"), ("target", "https://example.com")])
        .await
        .assert_redirect_to("/login");

    app.assert_database_empty("monitors").await;
}

#[laravel::test]
async fn adding_a_monitor_checks_it_at_once(app: Application) -> laravel::Result<()> {
    let http = client::fake().with("https://example.com", "Bienvenue");
    let user = User::factory().create().await?;

    let response = app
        .post("/monitors")
        .form([
            ("name", "Site"),
            ("type", "http"),
            ("target", "https://example.com"),
            ("is_enabled", "1"),
        ])
        .acting_as(&user)
        .await;

    let monitor = Monitor::query().first_or_fail().await?;

    response.assert_redirect_to_route(monitors::show, monitor.id);
    http.assert_sent(|request| request.has_header("user-agent", "Driolia (surveillance)"));
    assert_eq!(monitor.status, ServerStatus::Online);
    assert_eq!(samples_of(&monitor).await?[0].readings["probe.up"], Reading::Value(1.0));

    Ok(())
}

#[laravel::test]
async fn adding_a_monitor_rejects_an_address_it_cannot_call(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    for (kind, target, message) in [
        (
            "http",
            "exemple.fr",
            "L'adresse doit commencer par http:// ou https://.",
        ),
        (
            "http",
            "file:///etc/passwd",
            "L'adresse doit commencer par http:// ou https://.",
        ),
        (
            "tcp",
            "db.exemple.fr",
            "L'adresse doit être de la forme hôte:port, par exemple db.exemple.fr:5432.",
        ),
    ] {
        app.post("/monitors")
            .form([("name", "Site"), ("type", kind), ("target", target)])
            .acting_as(&user)
            .await
            .assert_invalid_messages(&[("target", message)]);
    }

    app.assert_database_empty("monitors").await;

    Ok(())
}

#[laravel::test]
async fn adding_a_monitor_explains_what_is_missing(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.post("/monitors")
        .form([
            ("name", ""),
            ("type", "ping"),
            ("target", ""),
            ("server_id", "999999999"),
            ("expected_status", "42"),
        ])
        .acting_as(&user)
        .await
        .assert_invalid_messages(&[
            ("name", "Donne un nom à cette sonde."),
            ("type", "Choisis ce que la sonde vérifie."),
            ("target", "Indique ce que la sonde doit appeler."),
        ]);

    app.post("/monitors")
        .form([
            ("name", "Site"),
            ("type", "http"),
            ("target", "https://example.com"),
            ("server_id", "999999999"),
            ("expected_status", "42"),
        ])
        .acting_as(&user)
        .await
        .assert_invalid_messages(&[
            ("server_id", "Ce serveur n'existe plus."),
            (
                "expected_status",
                "Le code HTTP attendu doit être compris entre 100 et 599.",
            ),
        ]);

    Ok(())
}

#[laravel::test]
async fn the_form_remembers_that_the_checkbox_was_unticked(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.get("/monitors/create")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html(r#"class="checkbox" checked>"#);

    app.post("/monitors")
        .from("/monitors/create")
        .form([("name", "Site"), ("type", "tcp"), ("target", "nowhere")])
        .acting_as(&user)
        .follow_redirects()
        .await
        .assert_ok()
        .assert_see_html(r#"value="nowhere""#)
        .assert_see_html(r#"<option value="tcp" selected>"#)
        .assert_dont_see_html(r#"class="checkbox" checked>"#);

    Ok(())
}

#[laravel::test]
async fn a_monitor_can_be_added_from_the_page_of_its_server(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = create!(Server::factory() { name: "Atlas" }).await?;

    app.get(format!("/monitors/create?server={}", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html(&format!(r#"<option value="{}" selected>Atlas</option>"#, server.id));

    Ok(())
}

#[laravel::test]
async fn an_error_page_counts_as_a_failure(_app: Application) -> laravel::Result<()> {
    let _http = client::fake().with("*", 502);
    let mut monitor = Monitor::factory().create().await?;

    assert!(!monitor_checker::check(&mut monitor).await?);

    monitor.refresh().await?;
    assert_eq!(monitor.status, ServerStatus::Offline);
    assert_eq!(monitor.last_error.as_deref(), Some("Le site a répondu 502."));
    assert_eq!(monitor.metrics.len(), 1);
    assert_eq!(monitor.metric("probe.up"), Some(0.0));

    Ok(())
}

#[laravel::test]
async fn expectations_decide_what_counts_as_an_answer(_app: Application) -> laravel::Result<()> {
    for (expected_status, expected_text, status, body, error) in [
        (Some(401), None, 401, "", None),
        (Some(401), None, 200, "", Some("Le site a répondu 200 au lieu de 401.")),
        (None, Some("Panier"), 200, "<h1>Panier</h1>", None),
        (
            None,
            Some("Panier"),
            200,
            "<h1>Maintenance</h1>",
            Some("La page ne contient pas « Panier »."),
        ),
    ] {
        let _http = client::fake().with("*", client::response().status(status).body(body));
        let mut monitor = create!(Monitor::factory() { expected_status, expected_text }).await?;

        assert_eq!(monitor_checker::check(&mut monitor).await?, error.is_none());
        assert_eq!(monitor.last_error.as_deref(), error);
    }

    Ok(())
}

#[laravel::test]
async fn redirects_are_followed_unless_one_is_expected(_app: Application) -> laravel::Result<()> {
    let page = listen("HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nBienvenue").await?;
    let redirect =
        format!("HTTP/1.1 302 Found\r\nlocation: http://{page}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    let target = format!("http://{}", listen(redirect).await?);

    let mut follower = create!(Monitor::factory() { target: &target, expected_text: "Bienvenue" }).await?;
    assert!(monitor_checker::check(&mut follower).await?);
    assert!(follower.metric("probe.latency").is_some());
    assert_eq!(follower.metric("probe.certificate_days"), None);

    let mut strict = create!(Monitor::factory() { target: &target, expected_status: 302 }).await?;
    assert!(monitor_checker::check(&mut strict).await?);

    Ok(())
}

#[laravel::test]
async fn endless_redirects_and_closed_ports_are_failures(_app: Application) -> laravel::Result<()> {
    let circle = listen("HTTP/1.1 302 Found\r\nlocation: /\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await?;
    let mut monitor = create!(Monitor::factory() { target: format!("http://{circle}") }).await?;
    assert!(!monitor_checker::check(&mut monitor).await?);
    assert_eq!(
        monitor.last_error.as_deref(),
        Some("Pas de réponse : too many redirects")
    );

    let closed = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let mut monitor = create!(Monitor::factory() { target: format!("http://{closed}") }).await?;
    assert!(!monitor_checker::check(&mut monitor).await?);
    assert_eq!(
        monitor.last_error.as_deref(),
        Some("Pas de réponse : connexion refusée")
    );

    Ok(())
}

#[laravel::test]
async fn only_the_start_of_a_huge_page_is_read(_app: Application) -> laravel::Result<()> {
    let body = format!("{}Panier", "x".repeat(6 * 1024 * 1024));
    let huge = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let site = listen(huge).await?;
    let mut monitor = create!(Monitor::factory() { target: format!("http://{site}"), expected_text: "Panier" }).await?;

    assert!(!monitor_checker::check(&mut monitor).await?);
    assert_eq!(
        monitor.last_error.as_deref(),
        Some("La page ne contient pas « Panier ».")
    );

    Ok(())
}

#[laravel::test]
async fn an_untrusted_certificate_is_a_failure_but_its_expiry_is_still_read(app: Application) -> laravel::Result<()> {
    let site = listen_with_untrusted_certificate().await?;
    let mut monitor = create!(Monitor::factory() { target: format!("https://{site}") }).await?;

    app.travel_to("2030-01-20T12:00:00Z".parse::<Timestamp>()?);

    assert!(!monitor_checker::check(&mut monitor).await?);
    let error = monitor.last_error.clone().unwrap_or_default();
    assert!(error.starts_with("Pas de réponse : le certificat"), "{error}");
    assert_eq!(monitor.metric("probe.certificate_days"), Some(11.0));

    app.travel(20.days());

    monitor_checker::check(&mut monitor).await?;
    assert_eq!(monitor.metric("probe.certificate_days"), Some(-9.0));

    Ok(())
}

#[laravel::test]
async fn an_open_port_answers_and_a_closed_one_does_not(_app: Application) -> laravel::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut monitor = Monitor::factory()
        .tcp(&listener.local_addr()?.to_string())
        .create()
        .await?;

    assert!(monitor_checker::check(&mut monitor).await?);
    assert!(monitor.metric("probe.latency").is_some());

    drop(listener);

    assert!(!monitor_checker::check(&mut monitor).await?);
    assert_eq!(
        monitor.last_error.as_deref(),
        Some("Port fermé ou injoignable : connexion refusée")
    );

    Ok(())
}

#[laravel::test]
async fn a_failure_that_lasts_two_minutes_opens_a_problem(app: Application) -> laravel::Result<()> {
    let _http = client::fake().with("*", 500);
    let monitor = Monitor::factory().create().await?;

    for minutes in [0, 1, 1] {
        app.travel(minutes.minutes());
        app.command("monitors:check").await.assert_successful();
    }

    let problems = Problem::query()
        .filter(Problem::monitor_id.eq(monitor.id))
        .filter(Problem::is_open())
        .get()
        .await?;

    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].name, "Sonde en échec");

    Ok(())
}

#[laravel::test]
async fn a_monitor_stays_silent_while_its_server_is_in_maintenance(app: Application) -> laravel::Result<()> {
    let http = client::fake().with("hooks.example.com/*", 200).with("*", 500);
    let until = laravel::now() + 1.hour();
    let mut server = create!(Server::factory() { maintenance_until: until }).await?;
    let monitor = create!(Monitor::factory() { server: &server }).await?;
    NotificationChannel::factory().create().await?;

    for minutes in [0, 2] {
        app.travel(minutes.minutes());
        app.command("monitors:check").await.assert_successful();
    }

    let is_open = Problem::monitor_id.eq(monitor.id) & Problem::is_open();
    assert_eq!(Problem::query().filter(is_open).count().await?, 1);
    http.assert_not_sent(|request| request.url().contains("hooks.example.com"));

    update!(server {
        maintenance_until: None::<Timestamp>
    })
    .await?;
    app.command("monitors:check").await.assert_successful();
    http.assert_sent(|request| request.url().contains("hooks.example.com"));

    Ok(())
}

#[laravel::test]
async fn list_shows_every_monitor_with_its_state(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let metrics = [
        ("probe.up", 1.0),
        ("probe.latency", 184.0),
        ("probe.certificate_days", 62.0),
    ]
    .map(|(key, value)| (key.to_owned(), value));
    let shop = create!(Monitor::factory() { name: "Boutique", metrics: BTreeMap::from(metrics) }).await?;
    create!(Monitor::factory() { name: "Ancien site", is_enabled: false }).await?;
    let readings = [("probe.latency".to_owned(), Reading::Value(184.0))];
    create!(MetricSample::factory() {
        monitor: &shop,
        readings: BTreeMap::from(readings),
    })
    .await?;

    app.get("/monitors")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&[
            "Ancien site",
            "en pause",
            "Boutique",
            "stroke-accent",
            "184 ms",
            "62 j",
            "En ligne",
        ]);

    Ok(())
}

#[laravel::test]
async fn page_shows_the_availability_rounded_down_and_the_incidents(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let monitor = Monitor::factory().create().await?;

    for up in [0.0, 1.0, 1.0] {
        let readings = [("probe.up".to_owned(), Reading::Value(up))];
        create!(MetricSample::factory() {
            monitor: &monitor,
            readings: BTreeMap::from(readings),
        })
        .await?;
    }
    create!(Problem::factory() {
        monitor: &monitor,
        name: "Sonde en échec",
        metric_key: "probe.up",
        detail: "Le site a répondu 500.",
    })
    .await?;
    create!(Problem::factory() {
        monitor: &monitor,
        name: "Pas encore un incident",
        state: ProblemState::Pending,
        opened_at: None::<Timestamp>,
    })
    .await?;

    app.get(format!("/monitors/{}?range=n-importe-quoi", monitor.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&[
            "Disponibilité sur 24 h",
            "66,66 %",
            "Incidents",
            "Sonde en échec",
            "Le site a répondu 500.",
            "en cours depuis 5 min",
        ])
        .assert_dont_see("Pas encore un incident");

    Ok(())
}

#[laravel::test]
async fn check_now_reports_the_result(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let monitor = create!(Monitor::factory() { name: "Boutique" }).await?;
    let page = format!("/monitors/{}", monitor.id);
    let _http = client::fake().with("*", client::sequence().push(200).push(404));

    app.post(format!("{page}/check"))
        .from(&page)
        .acting_as(&user)
        .await
        .assert_redirect_back()
        .assert_session_has("status", "Boutique répond correctement.");

    app.post(format!("{page}/check"))
        .from(&page)
        .acting_as(&user)
        .await
        .assert_redirect_back_with_errors(&["connection"])
        .assert_invalid_messages(&[("connection", "Le site a répondu 404.")]);

    Ok(())
}

#[laravel::test]
async fn updating_a_monitor_to_a_port_forgets_what_only_applied_to_a_site(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let mut monitor =
        create!(Monitor::factory() { server: &server, expected_status: 200, expected_text: "Panier" }).await?;

    app.get(format!("/monitors/{}/edit", monitor.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html(r#"value="Panier""#);

    app.put(format!("/monitors/{}", monitor.id))
        .form([
            ("name", "Base"),
            ("type", "tcp"),
            ("target", "db.example.com:5432"),
            ("server_id", ""),
            ("expected_status", "200"),
            ("expected_text", "Panier"),
        ])
        .acting_as(&user)
        .await
        .assert_redirect_to_route(monitors::show, monitor.id)
        .assert_session_has("status", "Sonde enregistrée.");

    monitor.refresh().await?;
    assert_eq!(monitor.kind, MonitorType::Tcp);
    assert_eq!(monitor.target, "db.example.com:5432");
    assert!(!monitor.is_enabled);
    assert_eq!(
        (monitor.server_id, monitor.expected_status, monitor.expected_text),
        (None, None, None)
    );

    Ok(())
}

#[laravel::test]
async fn deleting_a_monitor_removes_its_history(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let monitor = create!(Monitor::factory() { name: "Boutique" }).await?;
    let sample = create!(MetricSample::factory() { monitor: &monitor }).await?;

    app.delete(format!("/monitors/{}", monitor.id))
        .acting_as(&user)
        .await
        .assert_redirect_to("/monitors")
        .assert_session_has("status", "La sonde Boutique est supprimée, avec son historique.");

    app.assert_model_missing(&monitor).await;
    app.assert_model_missing(&sample).await;

    Ok(())
}
