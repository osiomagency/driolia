use laravel::testing::prelude::*;

use app::models::{CommandLog, Server, User};
use app::services::ssh::{CommandResult, ServerConnectionError};
use app::testing::fake_ssh;

const UNITS: &str = include_str!("../fixtures/systemctl-list-units.txt");

#[laravel::test]
async fn the_services_tab_lists_the_services_of_the_server(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to("systemctl list-units", CommandResult::new(UNITS, 0));
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/services", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&[
            "backup.service",
            "en échec",
            "nginx.service",
            "en marche",
            "Redémarrer",
            "mysql.service",
            "arrêté",
            "Démarrer",
        ])
        .assert_dont_see("auditd.service")
        .assert_dont_see("<html");

    Ok(())
}

#[laravel::test]
async fn the_services_tab_reports_why_the_listing_failed(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/services", server.id);

    ssh.respond_to("systemctl", CommandResult::new("sh: systemctl: not found\n", 127));
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("La commande a échoué sur le serveur : sh: systemctl: not found")
        .assert_dont_see("Aucun service systemd");

    ssh.forget_responses().respond_to(
        "systemctl",
        CommandResult {
            timed_out: true,
            ..CommandResult::default()
        },
    );
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("La commande a échoué sur le serveur : délai dépassé");

    ssh.forget_responses().fail_on(
        "systemctl",
        ServerConnectionError::Failed("Impossible de joindre le serveur.".into()),
    );
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Impossible de joindre le serveur.");

    Ok(())
}

#[laravel::test]
async fn a_server_without_services_says_so(app: Application) -> laravel::Result<()> {
    fake_ssh(&app);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/services", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Aucun service systemd trouvé sur ce serveur.");

    Ok(())
}

#[laravel::test]
async fn text_from_the_server_cannot_inject_markup(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to(
        "systemctl",
        CommandResult::new(
            "x'onclick='alert(1).service loaded active running <script>alert(1)</script>\n",
            0,
        ),
    );
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/services", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see_html("<script>")
        .assert_dont_see_html("x'onclick='")
        .assert_see_html("&lt;script&gt;");

    Ok(())
}

#[laravel::test]
async fn restarting_a_service_runs_systemctl_and_records_it(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.post(format!("/servers/{}/services", server.id))
        .acting_as(&user)
        .form([("unit", "nginx.service"), ("action", "restart")])
        .await
        .assert_ok()
        .assert_see("nginx.service a été redémarré.");

    ssh.assert_ran("systemctl restart 'nginx.service'");

    let log = CommandLog::query().sole().await?;
    assert_eq!(log.server_id, server.id);
    assert_eq!(log.user_id, Some(user.id));
    assert_eq!(log.command, "systemctl restart 'nginx.service'");
    assert_eq!(log.exit_code, Some(0));

    Ok(())
}

#[laravel::test]
async fn a_service_action_goes_through_sudo_when_the_panel_is_not_root(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().without_root().create().await?;
    let user = User::factory().create().await?;

    app.post(format!("/servers/{}/services", server.id))
        .acting_as(&user)
        .form([("unit", "nginx.service"), ("action", "stop")])
        .await
        .assert_ok()
        .assert_see("nginx.service a été arrêté.");

    ssh.assert_ran("sudo -n systemctl stop 'nginx.service'");

    Ok(())
}

#[laravel::test]
async fn a_service_action_shows_the_error_printed_by_the_server(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to(
        "systemctl start",
        CommandResult::new("Failed to start mysql.service: Unit mysql.service not found.\n", 5),
    );
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.post(format!("/servers/{}/services", server.id))
        .acting_as(&user)
        .form([("unit", "mysql.service"), ("action", "start")])
        .await
        .assert_ok()
        .assert_see("mysql.service : Failed to start mysql.service: Unit mysql.service not found.")
        .assert_dont_see("a été démarré");

    Ok(())
}

#[laravel::test]
async fn a_service_action_that_fails_silently_or_cannot_connect_is_explained(app: Application) -> laravel::Result<()> {
    fake_ssh(&app)
        .respond_to("systemctl stop", CommandResult::new("", 1))
        .fail_on(
            "systemctl start",
            ServerConnectionError::Failed("Impossible de joindre le serveur.".into()),
        );
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    for (action, message) in [
        ("stop", "nginx.service : la commande a échoué."),
        ("start", "Impossible de joindre le serveur."),
    ] {
        app.post(format!("/servers/{}/services", server.id))
            .acting_as(&user)
            .form([("unit", "nginx.service"), ("action", action)])
            .await
            .assert_ok()
            .assert_see(message);
    }

    Ok(())
}

#[laravel::test]
async fn a_service_action_rejects_anything_but_a_service_name(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    for unit in ["nginx.service; reboot", "--force.service", "$(reboot).service", ""] {
        app.post(format!("/servers/{}/services", server.id))
            .acting_as(&user)
            .form([("unit", unit), ("action", "restart")])
            .await
            .assert_invalid(&["unit"]);
    }

    ssh.assert_nothing_ran();

    Ok(())
}

#[laravel::test]
async fn a_service_action_is_start_stop_or_restart(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    for action in ["mask", "Restart", ""] {
        app.post(format!("/servers/{}/services", server.id))
            .acting_as(&user)
            .form([("unit", "nginx.service"), ("action", action)])
            .await
            .assert_invalid(&["action"]);
    }

    ssh.assert_nothing_ran();

    Ok(())
}

#[laravel::test]
async fn the_journal_of_a_service_shows_its_latest_lines(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to(
        "journalctl",
        CommandResult::new("Dec 26 nginx[1]: started <b>ok</b>\n", 0),
    );
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/services/logs?unit=nginx.service", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Dec 26 nginx[1]: started")
        .assert_dont_see_html("<b>ok</b>");

    ssh.assert_ran("journalctl -u 'nginx.service' -n 200 --no-pager 2>&1");

    Ok(())
}

#[laravel::test]
async fn the_journal_explains_when_it_is_empty_or_unreachable(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/services/logs?unit=nginx.service", server.id);

    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Le journal est vide.");

    ssh.fail_on(
        "journalctl",
        ServerConnectionError::Failed("Impossible de joindre le serveur.".into()),
    );
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Impossible de joindre le serveur.");

    Ok(())
}

#[laravel::test]
async fn the_journal_rejects_anything_but_a_service_name(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    for query in ["?unit=nginx.service%3B%20reboot", "?unit=--file.service", ""] {
        app.get(format!("/servers/{}/services/logs{query}", server.id))
            .acting_as(&user)
            .await
            .assert_bad_request();
    }

    ssh.assert_nothing_ran();

    Ok(())
}
