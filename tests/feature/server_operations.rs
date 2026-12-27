use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{CommandLog, Server, User};
use app::services::ssh::{CommandResult, ServerConnectionError};
use app::testing::fake_ssh;

#[laravel::test]
async fn the_busiest_processes_are_listed(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to(
        "ps -eo",
        CommandResult::new(
            "    PID USER     %CPU %MEM COMMAND\n   1234 www-data 12.5  3.1 php-fpm8.4\n",
            0,
        ),
    );
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/processes", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&["php-fpm8.4", "www-data", "1234", "12,5 %", "3,1 %"]);

    Ok(())
}

#[laravel::test]
async fn the_process_list_reports_why_it_failed(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).fail_on(
        "ps -eo",
        ServerConnectionError::Failed("Impossible de joindre le serveur.".into()),
    );
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/processes", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Impossible de joindre le serveur.");

    Ok(())
}

#[laravel::test]
async fn a_reboot_is_scheduled_one_minute_ahead_and_recorded(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = create!(Server::factory().without_root() { name: "web-1" }).await?;
    let user = User::factory().create().await?;
    let page = format!("/servers/{}", server.id);

    app.post(format!("{page}/reboot"))
        .from(&page)
        .acting_as(&user)
        .await
        .assert_redirect_back()
        .assert_session_has("status", "web-1 redémarrera dans une minute.");

    ssh.assert_ran("sudo -n shutdown -r +1");

    let log = CommandLog::query().sole().await?;
    assert_eq!(log.user_id, Some(user.id));
    assert_eq!(log.command, "sudo -n shutdown -r +1");

    Ok(())
}

#[laravel::test]
async fn a_reboot_reports_why_it_was_not_scheduled(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().without_root().create().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/reboot", server.id);

    ssh.respond_to("shutdown", CommandResult::new("sudo: a password is required\n", 1));
    app.post(&path)
        .acting_as(&user)
        .await
        .assert_redirect()
        .assert_invalid_messages(&[(
            "connection",
            "Le redémarrage n'a pas pu être programmé : sudo: a password is required",
        )]);

    ssh.forget_responses().fail_on(
        "shutdown",
        ServerConnectionError::Failed("Impossible de joindre le serveur.".into()),
    );
    app.post(&path)
        .acting_as(&user)
        .await
        .assert_redirect()
        .assert_invalid_messages(&[("connection", "Impossible de joindre le serveur.")]);

    Ok(())
}

#[laravel::test]
async fn guests_cannot_operate_a_server(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;

    for action in ["reboot", "services", "containers", "maintenance"] {
        app.post(format!("/servers/{}/{action}", server.id))
            .await
            .assert_redirect_to("/login");
    }

    ssh.assert_nothing_ran();

    Ok(())
}

#[laravel::test]
async fn alerts_are_silenced_for_the_chosen_duration(app: Application) -> laravel::Result<()> {
    let server = create!(Server::factory() { name: "web-1" }).await?;
    let user = User::factory().create().await?;

    app.post(format!("/servers/{}/maintenance", server.id))
        .acting_as(&user)
        .form([("hours", "4")])
        .await
        .assert_redirect()
        .assert_session_has("status", "Alertes de web-1 suspendues pendant 4 heures.");

    app.travel(3.hours());
    assert!(Server::find_or_fail(server.id).await?.is_in_maintenance());

    app.travel(2.hours());
    assert!(!Server::find_or_fail(server.id).await?.is_in_maintenance());

    Ok(())
}

#[laravel::test]
async fn alerts_are_only_silenced_for_an_offered_duration(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    for hours in ["5", "-1", "abc", ""] {
        app.post(format!("/servers/{}/maintenance", server.id))
            .acting_as(&user)
            .form([("hours", hours)])
            .await
            .assert_invalid(&["hours"]);
    }

    assert_eq!(Server::find_or_fail(server.id).await?.maintenance_until, None);

    Ok(())
}

#[laravel::test]
async fn a_maintenance_can_be_ended_early(app: Application) -> laravel::Result<()> {
    let server = create!(Server::factory() {
        name: "web-1",
        maintenance_until: laravel::now().timestamp() + 4.hours(),
    })
    .await?;
    let user = User::factory().create().await?;

    app.delete(format!("/servers/{}/maintenance", server.id))
        .acting_as(&user)
        .await
        .assert_redirect()
        .assert_session_has("status", "Les alertes de web-1 sont de nouveau envoyées.");

    assert_eq!(Server::find_or_fail(server.id).await?.maintenance_until, None);

    Ok(())
}
