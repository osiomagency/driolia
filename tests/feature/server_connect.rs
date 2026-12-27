use laravel::model::create;
use laravel::testing::prelude::*;

use app::http::handlers::connect;
use app::models::{Server, ServerStatus};
use app::services::ssh::ServerConnectionError;
use app::testing::fake_ssh;

const PROBE_OUTPUT: &str = include_str!("../fixtures/probe-output.txt");

fn connect_url(server: &Server) -> String {
    format!("/connect/{}", server.connect_token.as_deref().unwrap())
}

#[laravel::test]
async fn the_script_authorizes_the_key_of_the_pending_server_and_calls_the_panel_back(
    app: Application,
) -> laravel::Result<()> {
    let server = create!(Server::factory().pending() { username: "deploy" }).await?;
    let callback_url = route!(connect::store, server.connect_token.as_deref())?;

    let response = app.get(connect_url(&server)).await;
    response
        .assert_ok()
        .assert_header("content-type", "text/plain; charset=UTF-8");

    let script = response.text();

    assert!(script.starts_with("#!/bin/sh\n"));
    assert!(script.contains("PANEL_USER='deploy'\n"));
    assert!(script.contains(&format!("PUBLIC_KEY='{}'\n", server.public_key)));
    assert!(script.contains(&format!("CALLBACK_URL='{callback_url}'\n")));
    assert!(callback_url.ends_with(&connect_url(&server)));
    assert!(script.contains(r#"printf '%s\n' "$PUBLIC_KEY" >> "$AUTHORIZED_KEYS""#));
    assert!(!script.contains(server.private_key.as_str()));

    Ok(())
}

#[laravel::test]
async fn an_unknown_token_is_not_found(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().pending().create().await?;
    let connected = Server::factory().create().await?;

    for path in [
        "/connect/not-a-real-token".to_owned(),
        connect_url(&server).to_uppercase().replace("/CONNECT/", "/connect/"),
        format!("/connect/{}", connected.id),
        "/connect/null".to_owned(),
    ] {
        app.get(&path).await.assert_not_found();
        app.post(&path).await.assert_not_found();
    }

    ssh.assert_nothing_ran();

    Ok(())
}

#[laravel::test]
async fn the_token_stops_working_once_the_server_is_connected(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to_probe(PROBE_OUTPUT);
    let server = Server::factory().pending().create().await?;

    app.post(connect_url(&server)).await.assert_ok();

    app.get(connect_url(&server)).await.assert_not_found();
    app.post(connect_url(&server)).await.assert_not_found();

    Ok(())
}

#[laravel::test]
async fn the_callback_connects_the_server_and_records_the_address_it_called_from(
    app: Application,
) -> laravel::Result<()> {
    fake_ssh(&app).respond_to_probe(PROBE_OUTPUT);
    let server = create!(Server::factory().pending() { name: "web-1", host: None::<String> }).await?;

    let response = app
        .post(connect_url(&server))
        .with_ip([198, 51, 100, 7])
        .header("x-forwarded-for", "192.0.2.66")
        .header("sec-fetch-site", "none")
        .form([("hostname", "web-prod-1"), ("host", "192.0.2.66")])
        .await;

    response.assert_ok();
    assert_eq!(
        response.text(),
        "Serveur connecté à Driolia : web-1 est maintenant visible dans le panel.\n"
    );

    let server = server.fresh().await?.unwrap();

    assert_eq!(server.host.as_deref(), Some("198.51.100.7"));
    assert_eq!(server.status, ServerStatus::Online);
    assert_eq!(server.metric("cpu.usage"), Some(37.0));

    Ok(())
}

#[laravel::test]
async fn the_callback_keeps_the_address_entered_in_the_panel(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to_probe(PROBE_OUTPUT);
    let server = create!(Server::factory().pending() { host: "web-1.example.com" }).await?;

    app.post(connect_url(&server))
        .with_ip([198, 51, 100, 7])
        .await
        .assert_ok();

    assert_eq!(
        server.fresh().await?.unwrap().host.as_deref(),
        Some("web-1.example.com")
    );

    Ok(())
}

#[laravel::test]
async fn the_callback_explains_what_to_fix_when_the_panel_cannot_connect_back(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).fail_on(
        "read_counters",
        ServerConnectionError::Failed("Impossible de joindre 198.51.100.7:22 : délai dépassé".to_owned()),
    );
    let server = create!(Server::factory().pending() { host: None::<String> }).await?;

    let response = app.post(connect_url(&server)).with_ip([198, 51, 100, 7]).await;

    response.assert_ok();
    assert_eq!(
        response.text(),
        "Clé installée, mais le panel n'a pas pu se connecter à 198.51.100.7:22.\n\
         Impossible de joindre 198.51.100.7:22 : délai dépassé\n\
         Corrige l'adresse ou le port dans le panel, puis clique sur « Tester la connexion ».\n"
    );

    let server = server.fresh().await?.unwrap();

    assert_eq!(server.status, ServerStatus::Pending);
    assert!(server.connect_token.is_some());

    Ok(())
}
