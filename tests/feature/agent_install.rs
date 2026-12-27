use std::process::Command;

use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{Connection, MetricSample, Server, ServerAgent, ServerStatus, User};
use app::services::agent::{installer, keys};
use app::testing::fake_ssh;

fn https_panel() -> Application {
    app::testing::configure()
        .with_env("APP_URL", "https://panel.example.com")
        .create()
}

fn clear_text_panel() -> Application {
    app::testing::configure()
        .with_env("APP_URL", "http://panel.example.com")
        .create()
}

async fn agent_of(server: &Server) -> laravel::Result<ServerAgent> {
    Ok(ServerAgent::of(server.id)
        .await?
        .expect("the server should have an agent"))
}

async fn install_path(server: &Server) -> laravel::Result<String> {
    let token = agent_of(server).await?.install_token.expect("a link should be open");

    Ok(format!("/agent/install/{token}"))
}

#[laravel::test]
async fn a_server_can_be_added_with_an_agent_and_no_address(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let user = User::factory().create().await?;

    app.post("/servers")
        .acting_as(&user)
        .form([("name", "web-1"), ("connection", "metrics_agent")])
        .await
        .assert_valid(&[]);

    let server = Server::query().sole().await?;
    assert_eq!(server.connection, Connection::MetricsAgent);
    assert_eq!(server.status, ServerStatus::Pending);
    assert_eq!(server.connect_token, None);
    assert_eq!(
        agent_of(&server).await?.install_connection,
        Some(Connection::MetricsAgent)
    );

    let page = app.get(format!("/servers/{}", server.id)).acting_as(&user).await;
    page.assert_ok()
        .assert_see("Installer l'agent")
        .assert_see(&install_path(&server).await?)
        .assert_see("driolia-agent");
    ssh.assert_nothing_ran();

    app.post("/servers")
        .acting_as(&user)
        .form([("name", "web-2"), ("connection", "telnet")])
        .await
        .assert_invalid(&["connection"]);

    Ok(())
}

#[laravel::test(app = https_panel)]
async fn an_install_link_gives_one_key_and_never_works_again(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;

    app.post(format!("/servers/{}/agent", server.id))
        .acting_as(&user)
        .form([("connection", "agent")])
        .await
        .assert_valid(&[]);
    let path = install_path(&server).await?;

    // Nothing changes until the command is run on the server.
    assert_eq!(server.fresh().await?.unwrap().connection, Connection::Ssh);

    let script = app.get(&path).await;
    script
        .assert_ok()
        .assert_header("content-type", "text/plain; charset=UTF-8");
    let script = script.text();
    assert!(
        script.contains("PANEL_URL='https://panel.example.com'\nINSTALL_URL='https://panel.example.com/agent/install/")
    );
    assert!(script.contains("MODE='full'\n"));
    assert!(!script.contains("driolia-agent-1-"));

    let response = app.post(&path).await;
    response.assert_ok().assert_header("cache-control", "no-store");
    let key = response.text();
    let agent = agent_of(&server).await?;

    assert!(key.len() > 64);
    assert_ne!(agent.key_hash.as_deref(), Some(key.as_str()));
    assert_eq!(agent.key_hash.as_ref().map(String::len), Some(64));
    assert_eq!(agent.install_token, None);
    let installed = server.fresh().await?.unwrap();
    assert_eq!(installed.connection, Connection::Agent);
    // The server may still accept the former SSH key: the panel no longer has it.
    assert_ne!(installed.public_key, server.public_key);
    assert!(installed.private_key != server.private_key);
    assert_eq!(keys::owner(&key).await?.map(|agent| agent.server_id), Some(server.id));

    app.get(&path).await.assert_not_found();
    app.post(&path).await.assert_not_found();

    Ok(())
}

#[laravel::test(app = https_panel)]
async fn an_install_link_expires_and_a_new_one_replaces_it(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let url = format!("/servers/{}/agent", server.id);

    app.post(&url).acting_as(&user).form([("connection", "agent")]).await;
    let first = install_path(&server).await?;
    app.post(&url).acting_as(&user).form([("connection", "agent")]).await;
    let second = install_path(&server).await?;

    app.post(&first).await.assert_not_found();

    app.travel(25.hours());
    app.get(&second).await.assert_not_found();
    app.post(&second).await.assert_not_found();
    assert_eq!(agent_of(&server).await?.key_hash, None);

    Ok(())
}

#[laravel::test(app = clear_text_panel)]
async fn a_panel_in_clear_text_on_the_internet_serves_no_installer(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = create!(Server::factory().pending() { connection: Connection::Agent }).await?;

    app.post(format!("/servers/{}/agent", server.id))
        .acting_as(&user)
        .form([("connection", "agent")])
        .await;

    app.get(install_path(&server).await?).await.assert_forbidden();
    app.get(format!("/servers/{}", server.id))
        .acting_as(&user)
        .await
        .assert_see("Ce panel n'est pas en HTTPS")
        .assert_dont_see("curl -fsSL");

    Ok(())
}

#[laravel::test(app = https_panel)]
async fn a_metrics_agent_only_gets_full_access_by_being_installed_again(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().by_metrics_agent().create().await?;
    create!(ServerAgent::factory() { server_id: server.id }).await?;

    app.post(format!("/servers/{}/agent", server.id))
        .acting_as(&user)
        .form([("connection", "agent")])
        .await;
    assert_eq!(server.fresh().await?.unwrap().connection, Connection::MetricsAgent);
    app.post(format!("/servers/{}/commands", server.id))
        .acting_as(&user)
        .json(json!({ "command": "id" }))
        .await
        .assert_see("refuse toute commande");

    app.post(install_path(&server).await?).await.assert_ok();
    assert_eq!(server.fresh().await?.unwrap().connection, Connection::Agent);

    Ok(())
}

#[laravel::test]
async fn going_back_to_ssh_revokes_the_agent_and_keeps_the_history(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().by_agent().create().await?;
    create!(ServerAgent::factory() { server_id: server.id, key_hash: "a".repeat(64) }).await?;
    create!(MetricSample::factory() { server_id: server.id }).await?;
    let url = format!("/servers/{}/connection", server.id);

    app.put(&url)
        .acting_as(&user)
        .form([("host", "http://nope"), ("port", "22"), ("username", "root")])
        .await
        .assert_invalid(&["host"]);
    assert_eq!(server.fresh().await?.unwrap().connection, Connection::Agent);

    app.put(&url)
        .acting_as(&user)
        .form([("host", "203.0.113.9"), ("port", "2222"), ("username", "deploy")])
        .await
        .assert_valid(&[]);

    let server = server.fresh().await?.unwrap();
    assert_eq!(server.connection, Connection::Ssh);
    assert_eq!(server.host.as_deref(), Some("203.0.113.9"));
    assert_eq!((server.port, server.username.as_str()), (2222, "deploy"));
    assert_eq!(server.host_key, None);
    assert_eq!(agent_of(&server).await?.key_hash, None);
    assert_eq!(MetricSample::query().count().await?, 1);

    Ok(())
}

#[laravel::test]
async fn only_administrators_manage_agents(app: Application) -> laravel::Result<()> {
    let viewer = User::factory().viewer().create().await?;
    let server = Server::factory().by_agent().create().await?;
    create!(ServerAgent::factory() { server_id: server.id, key_hash: "a".repeat(64) }).await?;
    let agent = format!("/servers/{}/agent", server.id);

    app.get(&agent).acting_as(&viewer).await.assert_forbidden();
    app.post(&agent)
        .acting_as(&viewer)
        .form([("connection", "agent")])
        .await
        .assert_forbidden();
    app.delete(&agent).acting_as(&viewer).await.assert_forbidden();
    app.put(format!("/servers/{}/connection", server.id))
        .acting_as(&viewer)
        .form([("host", "203.0.113.9"), ("port", "22"), ("username", "root")])
        .await
        .assert_forbidden();

    let agent = agent_of(&server).await?;
    assert!(agent.key_hash.is_some());
    assert_eq!(agent.install_token, None);

    Ok(())
}

#[laravel::test]
async fn the_settings_show_the_state_of_the_agent_but_never_its_hash(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().by_agent().create().await?;
    create!(ServerAgent::factory() { server_id: server.id, key_hash: "f0".repeat(32), version: "0" }).await?;

    app.get(format!("/servers/{}?tab=settings", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Dernier contact")
        .assert_see("Cet agent est en version 0")
        .assert_see("agent.sh uninstall")
        .assert_see("ne se met jamais à jour tout seul")
        .assert_dont_see(&"f0".repeat(32));

    Ok(())
}

/// Only read: a run would install it.
#[laravel::test]
async fn the_installers_are_valid_in_every_shell(_app: Application) -> laravel::Result<()> {
    let directory = std::env::temp_dir().join(format!("driolia-installer-{}", std::process::id()));
    std::fs::create_dir_all(&directory)?;

    for connection in [Connection::Agent, Connection::MetricsAgent] {
        let script = installer(
            "https://panel.example.com",
            "https://panel.example.com/agent/install/a",
            connection,
        );
        assert!(!script.contains('\r'));

        // Each file of the agent, then the installer itself.
        let mut parts: Vec<&str> = script
            .split("<<'FIN_DU_FICHIER_DRIOLIA'\n")
            .skip(1)
            .filter_map(|part| part.split_once("FIN_DU_FICHIER_DRIOLIA\n"))
            .map(|(file, _)| file)
            .filter(|file| !file.starts_with("[Unit]"))
            .collect();
        assert_eq!(parts.len(), if connection == Connection::Agent { 2 } else { 4 });
        parts.push(&script);

        for (index, part) in parts.iter().enumerate() {
            let path = directory.join(format!("{index}.sh"));
            std::fs::write(&path, part)?;

            for shell in [&["sh"][..], &["dash"], &["busybox", "sh"]] {
                let Ok(output) = Command::new(shell[0]).args(&shell[1..]).arg("-n").arg(&path).output() else {
                    continue;
                };
                let errors = String::from_utf8_lossy(&output.stderr);

                assert!(output.status.success(), "{shell:?}: {errors}");
            }
        }
    }

    std::fs::remove_dir_all(&directory)?;

    Ok(())
}

/// The choice of an agent, further down the same page, must not hide the SSH fields of a server.
#[laravel::test]
async fn only_the_form_that_offers_ssh_hides_its_fields(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let connected = Server::factory().create().await?;
    let pending = Server::factory().pending().create().await?;

    app.get("/servers/create")
        .acting_as(&user)
        .await
        .assert_see_html("data-toggles=\"[data-ssh-only]\"");

    for path in [
        format!("/servers/{}?tab=settings", connected.id),
        format!("/servers/{}", pending.id),
    ] {
        app.get(path)
            .acting_as(&user)
            .await
            .assert_ok()
            .assert_see_html("name=\"host\"")
            .assert_see_html("value=\"metrics_agent\"")
            .assert_dont_see_html("data-toggles=\"[data-ssh-only]\"");
    }

    Ok(())
}
