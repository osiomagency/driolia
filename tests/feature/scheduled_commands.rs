use laravel::model::{create, update};
use laravel::task;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;

use app::http::handlers::scheduled_commands;
use app::models::{CommandLog, Frequency, Schedule, ScheduledCommand, Server, ServerGroup, User};
use app::services::ssh::{CommandResult, ServerConnectionError};
use app::support::scope::Scope;
use app::testing::fake_ssh;

/// What the form sends for a command that runs every night on every server.
fn form<'a>(changes: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    [
        ("name", "Nettoyage"),
        ("command", "docker system prune -f"),
        ("scope", "all"),
        ("frequency", "daily"),
        ("time", "03:00"),
        ("weekday", "1"),
        ("month_day", "1"),
        ("is_enabled", "1"),
    ]
    .into_iter()
    .map(|(name, value)| {
        let changed = changes.iter().find(|(field, _)| *field == name);

        (name, changed.map_or(value, |(_, value)| *value))
    })
    .collect()
}

async fn run_due(app: &Application) {
    app.command("commands:run").await.assert_successful();
}

#[laravel::test]
async fn the_next_time_follows_the_clock_of_the_panel(_app: Application) -> laravel::Result<()> {
    let next = |frequency, time, weekday, month_day, from: &str| -> laravel::Result<String> {
        let schedule = Schedule {
            frequency,
            time,
            weekday,
            month_day,
        };

        Ok(schedule.next_after(from.parse::<Timestamp>()?)?.to_string())
    };

    // Paris is one hour ahead in winter, two in summer. December 26, 2026 is a Saturday.
    let cases = [
        (
            Frequency::Hourly,
            "00:15",
            "2026-12-26T10:14:59Z",
            "2026-12-26T10:15:00Z",
        ),
        (
            Frequency::Hourly,
            "00:15",
            "2026-12-26T10:15:00Z",
            "2026-12-26T11:15:00Z",
        ),
        (
            Frequency::Daily,
            "03:00",
            "2026-12-26T01:59:00Z",
            "2026-12-26T02:00:00Z",
        ),
        (
            Frequency::Daily,
            "03:00",
            "2026-12-26T02:00:00Z",
            "2026-12-27T02:00:00Z",
        ),
        (
            Frequency::Daily,
            "03:00",
            "2026-07-01T10:00:00Z",
            "2026-07-02T01:00:00Z",
        ),
        (
            Frequency::Weekly,
            "03:00",
            "2026-12-26T10:00:00Z",
            "2026-12-28T02:00:00Z",
        ),
        (
            Frequency::Weekly,
            "03:00",
            "2026-12-28T02:00:00Z",
            "2027-01-04T02:00:00Z",
        ),
        (
            Frequency::Monthly,
            "03:00",
            "2026-12-26T10:00:00Z",
            "2027-01-01T02:00:00Z",
        ),
        (
            Frequency::Monthly,
            "03:00",
            "2027-01-01T02:00:00Z",
            "2027-02-01T02:00:00Z",
        ),
        // The clocks skip this hour that night.
        (
            Frequency::Daily,
            "02:30",
            "2026-03-28T12:00:00Z",
            "2026-03-29T01:30:00Z",
        ),
    ];

    for (frequency, time, from, expected) in cases {
        assert_eq!(
            next(frequency, time, 1, 1, from)?,
            expected,
            "{frequency:?} from {from}"
        );
    }

    Ok(())
}

#[laravel::test]
async fn a_command_is_scheduled_for_a_group(app: Application) -> laravel::Result<()> {
    app.travel_to("2026-12-26T10:00:00Z".parse::<Timestamp>()?);
    let user = User::factory().create().await?;
    let group = create!(ServerGroup::factory() { name: "Production" }).await?;
    let scope = format!("group:{}", group.id);

    app.post("/scheduled-commands")
        .acting_as(&user)
        .form(form(&[("scope", &scope), ("frequency", "weekly"), ("weekday", "7")]))
        .await
        .assert_redirect_to_route(scheduled_commands::index, ())
        .assert_session_has("status", "Commande « Nettoyage » programmée.");

    let command = ScheduledCommand::query().sole().await?;
    assert_eq!(command.scope, Scope::group(group.id));
    assert_eq!(command.next_run_at, Some("2026-12-27T02:00:00Z".parse()?));

    app.get("/scheduled-commands")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&[
            "Nettoyage",
            "Toutes les semaines, le dimanche à 03:00",
            "Groupe Production",
            "Jamais lancée",
        ]);
    app.get(format!("/scheduled-commands/{}/edit", command.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html(&format!(r#"<input type="hidden" name="scope" value="{scope}""#))
        .assert_see("Production");

    Ok(())
}

#[laravel::test]
async fn wrong_values_are_explained(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    for (field, value, message) in [
        ("name", "", "Donne un nom à cette commande."),
        ("command", "", "Indique la commande à exécuter."),
        ("scope", "", "Choisis où lancer la commande."),
        ("scope", "server:999", "Ce serveur ou ce groupe n'existe plus."),
        ("scope", "partout", "Ce serveur ou ce groupe n'existe plus."),
        ("frequency", "yearly", "Choisis une fréquence."),
        ("time", "25:00", "Indique une heure, par exemple 03:00."),
        ("weekday", "8", "Choisis un jour."),
        ("month_day", "31", "Le jour doit être compris entre 1 et 28."),
    ] {
        app.post("/scheduled-commands")
            .acting_as(&user)
            .form(form(&[(field, value)]))
            .await
            .assert_invalid_messages(&[(field, message)]);
    }

    app.assert_database_count("scheduled_commands", 0).await;

    Ok(())
}

#[laravel::test]
async fn a_due_command_runs_once_on_the_connected_servers_of_its_group(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to(
        "docker system prune",
        CommandResult::new("Total reclaimed space: 0B\n", 0),
    );
    let user = create!(User::factory() { name: "Noa" }).await?;
    let group = ServerGroup::factory().create().await?;
    let inside = create!(Server::factory() { name: "web-1", server_group_id: group.id }).await?;
    create!(Server::factory().pending() { server_group_id: group.id }).await?;
    Server::factory().create().await?;
    let command = create!(ScheduledCommand::factory().due() {
        scope: Scope::group(group.id),
        user_id: user.id,
    })
    .await?;

    run_due(&app).await;
    run_due(&app).await;

    assert_eq!(ssh.commands(), ["docker system prune -f"]);
    let log = CommandLog::query().sole().await?;
    assert_eq!(
        (log.server_id, log.scheduled_command_id, log.user_id, log.exit_code),
        (inside.id, Some(command.id), Some(user.id), Some(0)),
    );
    assert!(command.fresh().await?.unwrap().next_run_at > Some(laravel::now().timestamp()));

    app.get("/scheduled-commands")
        .acting_as(&user)
        .await
        .assert_see("réussie");
    app.get(format!("/servers/{}?tab=history", inside.id))
        .acting_as(&user)
        .await
        .assert_see("Programmée : Nettoyage");
    // The recent activity of the dashboard is that of people.
    app.get("/")
        .acting_as(&user)
        .await
        .assert_dont_see("docker system prune -f");

    Ok(())
}

#[laravel::test]
async fn a_paused_a_later_and_a_missed_command_do_not_run(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    Server::factory().create().await?;
    create!(ScheduledCommand::factory().due() { is_enabled: false }).await?;
    ScheduledCommand::factory().create().await?;
    let missed = create!(ScheduledCommand::factory() {
        next_run_at: laravel::now().timestamp() - 2.hours(),
    })
    .await?;

    run_due(&app).await;

    ssh.assert_nothing_ran();
    assert!(missed.fresh().await?.unwrap().next_run_at > Some(laravel::now().timestamp()));

    Ok(())
}

#[laravel::test]
async fn a_failure_is_counted(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).fail_on(
        "docker system prune",
        ServerConnectionError::Failed("Impossible de joindre le serveur.".into()),
    );
    let user = User::factory().create().await?;
    Server::factory().create().await?;
    Server::factory().create().await?;
    ScheduledCommand::factory().due().create().await?;

    run_due(&app).await;

    app.get("/scheduled-commands")
        .acting_as(&user)
        .await
        .assert_see("2 échecs sur 2");

    Ok(())
}

#[laravel::test]
async fn a_command_can_be_run_without_waiting(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let user = User::factory().create().await?;
    let command = ScheduledCommand::factory().create().await?;
    let run = format!("/scheduled-commands/{}/run", command.id);

    app.post(&run)
        .acting_as(&user)
        .await
        .assert_invalid_messages(&[("connection", "Aucun serveur connecté sur lequel la lancer.")]);
    Server::factory().create().await?;
    app.post(&run).acting_as(&user).await.assert_session_has(
        "status",
        "« Nettoyage » est lancée sur 1 serveur. Recharge la page pour voir les résultats.",
    );

    // It goes on after the response.
    task::timeout(5.seconds(), async {
        while CommandLog::query().count().await? == 0 {
            task::sleep(10.milliseconds()).await;
        }

        Ok::<_, laravel::Error>(())
    })
    .await??;
    ssh.assert_ran("docker system prune -f");

    Ok(())
}

#[laravel::test]
async fn it_never_spreads_when_its_server_or_its_group_goes_away(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let group = ServerGroup::factory().create().await?;
    create!(ScheduledCommand::factory() { scope: Scope::server(server.id) }).await?;
    create!(ScheduledCommand::factory() { scope: Scope::group(group.id) }).await?;

    app.get(format!("/server-groups/{}/edit", group.id))
        .acting_as(&user)
        .await
        .assert_see("Seront aussi supprimées : 1 commande programmée.");
    app.delete(format!("/servers/{}", server.id)).acting_as(&user).await;
    app.delete(format!("/server-groups/{}", group.id))
        .acting_as(&user)
        .await;

    app.assert_database_count("scheduled_commands", 0).await;

    Ok(())
}

#[laravel::test]
async fn pausing_a_command_forgets_its_next_time(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let mut command = ScheduledCommand::factory().create().await?;
    update!(command { name: "Avant" }).await?;
    let paused: Vec<_> = form(&[])
        .into_iter()
        .filter(|(name, _)| *name != "is_enabled")
        .collect();

    app.put(format!("/scheduled-commands/{}", command.id))
        .acting_as(&user)
        .form(paused)
        .await
        .assert_redirect_to_route(scheduled_commands::index, ());

    let command = command.fresh().await?.unwrap();
    assert_eq!(
        (command.name.as_str(), command.is_enabled, command.next_run_at),
        ("Nettoyage", false, None)
    );

    Ok(())
}
