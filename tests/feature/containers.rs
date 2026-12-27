use laravel::testing::prelude::*;

use app::models::{CommandLog, Server, User};
use app::services::ssh::{CommandResult, ServerConnectionError};
use app::testing::fake_ssh;

const CONTAINERS: &str = include_str!("../fixtures/docker-ps.txt");

#[laravel::test]
async fn the_containers_tab_lists_the_containers_of_the_server(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to("docker ps", CommandResult::new(CONTAINERS, 0));
    let server = Server::factory().without_root().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/containers", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&["app-web", "nginx:1.27", "redis", "worker", "Exited (1) 2 hours ago"]);

    ssh.assert_ran("sudo -n docker ps -a --no-trunc --format '{{json .}}'");

    Ok(())
}

#[laravel::test]
async fn the_containers_tab_reports_why_the_listing_failed(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/containers", server.id);

    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Aucun conteneur Docker sur ce serveur.");

    ssh.fail_on(
        "docker ps",
        ServerConnectionError::Failed("Impossible de joindre le serveur.".into()),
    );
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Impossible de joindre le serveur.")
        .assert_dont_see("Aucun conteneur Docker");

    Ok(())
}

#[laravel::test]
async fn stopping_a_container_runs_docker_and_records_it(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.post(format!("/servers/{}/containers", server.id))
        .acting_as(&user)
        .form([("container", "app-web"), ("action", "stop")])
        .await
        .assert_ok()
        .assert_see("app-web a été arrêté.");

    ssh.assert_ran("docker stop 'app-web'");

    let log = CommandLog::query().sole().await?;
    assert_eq!(log.user_id, Some(user.id));
    assert_eq!(log.command, "docker stop 'app-web'");

    Ok(())
}

#[laravel::test]
async fn a_container_action_shows_the_error_printed_by_docker(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to(
        "docker restart",
        CommandResult::new("Error: No such container: redis\n", 1),
    );
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.post(format!("/servers/{}/containers", server.id))
        .acting_as(&user)
        .form([("container", "redis"), ("action", "restart")])
        .await
        .assert_ok()
        .assert_see("redis : Error: No such container: redis")
        .assert_dont_see("a été redémarré");

    Ok(())
}

#[laravel::test]
async fn a_container_action_rejects_bad_names_and_actions(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    for (container, action, field) in [
        ("app-web; reboot", "stop", "container"),
        ("--all", "stop", "container"),
        ("app-web", "rm", "action"),
    ] {
        app.post(format!("/servers/{}/containers", server.id))
            .acting_as(&user)
            .form([("container", container), ("action", action)])
            .await
            .assert_invalid(&[field]);
    }

    ssh.assert_nothing_ran();

    Ok(())
}

#[laravel::test]
async fn the_journal_of_a_container_reads_its_logs(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to("docker logs", CommandResult::new("ready to accept connections\n", 0));
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/containers/logs?container=redis", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("ready to accept connections");

    app.get(format!("/servers/{}/containers/logs?container=--follow", server.id))
        .acting_as(&user)
        .await
        .assert_bad_request();

    assert_eq!(ssh.commands(), ["docker logs --tail 200 'redis' 2>&1"]);

    Ok(())
}
