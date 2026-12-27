use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;

use app::models::{Connection, Inventory, Server, ServerStatus, User};
use app::services::ssh::CommandResult;
use app::services::update_refresher;
use app::testing::fake_ssh;

const REFRESH: &str = "apt-get -q";

fn list_read(hours_ago: i64) -> Inventory {
    Inventory {
        updates: Some(Vec::new()),
        updates_read_at: Some(laravel::now().timestamp() - hours_ago.hours()),
        ..Inventory::default()
    }
}

async fn due() -> laravel::Result<Vec<String>> {
    Ok(update_refresher::due()
        .await?
        .into_iter()
        .map(|server| server.name)
        .collect())
}

#[laravel::test]
async fn it_is_off_until_someone_turns_it_on(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let user = User::factory().create().await?;
    let mut server = create!(Server::factory() { name: "web", inventory: list_read(5_592) }).await?;

    assert_eq!(due().await?, Vec::<String>::new());

    let url = format!("/servers/{}/update-refresh", server.id);
    app.put(&url)
        .form([("is_enabled", "1")])
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Première actualisation dans les 5 minutes.");
    server.refresh().await?;
    assert!(server.refreshes_updates);
    assert_eq!(due().await?, ["web"]);

    app.put(&url).acting_as(&user).await.assert_ok();
    server.refresh().await?;
    assert!(!server.refreshes_updates);
    assert_eq!(due().await?, Vec::<String>::new());
    ssh.assert_nothing_ran();

    Ok(())
}

#[laravel::test]
async fn an_old_list_is_refreshed_once_a_day_then_read_again(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let mut server = create!(Server::factory().without_root() {
        name: "web",
        refreshes_updates: true,
        inventory: list_read(5_592)
    })
    .await?;
    let old = (laravel::now().timestamp() - 5_592.hours()).as_second();
    // The list stays old: only the time of the last request can hold the next one back.
    ssh.respond_to(REFRESH, CommandResult::new("Reading package lists...\n", 0))
        .respond_to(
            "section hardware",
            CommandResult::new(
                format!("@@hardware\nvendor=QEMU\n@@updates_read_at\n{old}\n@@updates_apt\nInst openssl [3.0.1] (3.0.2 Debian-Security:13/stable-security [amd64])\n"),
                0,
            ),
        );

    app.command("updates:refresh")
        .await
        .assert_successful()
        .assert_output_contains("web : liste actualisée");
    let commands = ssh.commands();
    assert_eq!(commands.len(), 2);
    assert!(commands[0].starts_with("sudo -n sh -c '"));
    assert!(!commands[0].contains("upgrade"), "nothing must be installed");
    server.refresh().await?;
    assert_eq!(server.metric("updates.pending"), Some(1.0));
    assert_eq!(server.updates_refresh_error, None);

    app.travel(23.hours());
    assert_eq!(due().await?, Vec::<String>::new());
    app.travel(2.hours());
    assert_eq!(due().await?, ["web"]);

    Ok(())
}

#[laravel::test]
async fn only_the_servers_that_need_it_are_asked(app: Application) -> laravel::Result<()> {
    fake_ssh(&app);
    let old = || list_read(48);
    create!(Server::factory() { name: "vieux", refreshes_updates: true, inventory: old() }).await?;
    create!(Server::factory() { name: "recent", refreshes_updates: true, inventory: list_read(5) }).await?;
    create!(Server::factory() { name: "sans-option", inventory: old() }).await?;
    create!(Server::factory() { name: "eteint", refreshes_updates: true, status: ServerStatus::Offline, inventory: old() })
        .await?;
    create!(Server::factory() { name: "metriques", refreshes_updates: true, connection: Connection::MetricsAgent, inventory: old() })
        .await?;

    assert_eq!(due().await?, ["vieux"]);

    Ok(())
}

#[laravel::test]
async fn a_failure_is_explained_and_tried_again_after_six_hours(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to(
        REFRESH,
        CommandResult::new(
            "Err:1 http://deb.debian.org\nE: Failed to fetch InRelease\nE: Some index files\n",
            100,
        ),
    );
    let user = User::factory().create().await?;
    let mut server =
        create!(Server::factory() { name: "web", refreshes_updates: true, inventory: list_read(48) }).await?;

    app.command("updates:refresh")
        .await
        .assert_output_contains("web : actualisation impossible, E: Failed to fetch InRelease");
    assert_eq!(ssh.commands().len(), 1);
    app.get(format!("/servers/{}?tab=inventory", server.id))
        .acting_as(&user)
        .await
        .assert_see("nouvel essai après 6 h : E: Failed to fetch InRelease");

    // What the hourly inventory then says of the list.
    server.refresh().await?;
    update!(server {
        inventory: list_read(0)
    })
    .await?;

    app.travel(5.hours());
    assert_eq!(due().await?, Vec::<String>::new());
    app.travel(2.hours());
    assert_eq!(due().await?, ["web"]);

    // Turning it on again asks at once.
    app.put(format!("/servers/{}/update-refresh", server.id))
        .form([("is_enabled", "1")])
        .acting_as(&user)
        .await
        .assert_ok();
    server.refresh().await?;
    assert_eq!(server.updates_refresh_error, None);
    assert_eq!(server.updates_refreshed_at, None::<Timestamp>);

    Ok(())
}

#[laravel::test]
async fn a_read_only_account_neither_sees_nor_changes_it(app: Application) -> laravel::Result<()> {
    fake_ssh(&app);
    let viewer = User::factory().viewer().create().await?;
    let mut server = create!(Server::factory() { inventory: list_read(1) }).await?;

    app.get(format!("/servers/{}?tab=inventory", server.id))
        .acting_as(&viewer)
        .await
        .assert_ok()
        .assert_dont_see("Actualiser la liste chaque jour");
    app.put(format!("/servers/{}/update-refresh", server.id))
        .form([("is_enabled", "1")])
        .acting_as(&viewer)
        .await
        .assert_forbidden();
    server.refresh().await?;
    assert!(!server.refreshes_updates);

    Ok(())
}
