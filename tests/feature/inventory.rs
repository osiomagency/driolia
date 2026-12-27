use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::testing::prelude::*;

use app::models::{Inventory, Server, User};
use app::monitoring::inventory_collector;
use app::services::ssh::{CommandResult, ServerConnectionError};
use app::testing::fake_ssh;

const INVENTORY: &str = include_str!("../fixtures/inventory-output.txt");

#[laravel::test]
async fn inventory_is_read_on_demand_and_shown(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).respond_to("section hardware", CommandResult::new(INVENTORY, 0));
    let user = User::factory().create().await?;
    let mut server = Server::factory().create().await?;

    app.post(format!("/servers/{}/inventory", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("AMD EPYC 7763 64-Core Processor")
        .assert_see_in_order(&[
            "443/tcp",
            "nginx",
            "toutes les adresses",
            "5432/tcp",
            "postgres",
            "le serveur seulement",
        ])
        .assert_see_in_order(&["openssl", "sécurité", "curl"])
        .assert_see("deploy");

    server.refresh().await?;

    assert_eq!(server.metric("updates.pending"), Some(2.0));
    assert_eq!(server.metric("updates.security"), Some(1.0));
    assert_eq!(server.metric("cpu.usage"), Some(12.0));

    Ok(())
}

#[laravel::test]
async fn a_failure_is_shown_and_keeps_the_previous_inventory(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).fail_on(
        "section hardware",
        ServerConnectionError::Failed("Impossible de joindre web-1.".into()),
    );
    let user = User::factory().create().await?;
    let inventory = Inventory {
        hardware: [("processor".to_owned(), "Ancien processeur".to_owned())].into(),
        ..Inventory::default()
    };
    let server = create!(Server::factory() { inventory }).await?;

    app.post(format!("/servers/{}/inventory", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Impossible de joindre web-1.")
        .assert_see("Ancien processeur");

    Ok(())
}

#[laravel::test]
async fn guests_cannot_read_the_inventory(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;

    app.post(format!("/servers/{}/inventory", server.id))
        .await
        .assert_redirect_to("/login");

    ssh.assert_nothing_ran();

    Ok(())
}

#[laravel::test]
async fn an_inventory_is_stale_after_an_hour_even_when_the_server_did_not_answer(
    app: Application,
) -> laravel::Result<()> {
    let slow = CommandResult {
        timed_out: true,
        ..CommandResult::default()
    };
    fake_ssh(&app).respond_to("section hardware", slow);
    app.freeze_second();
    let mut server = create!(Server::factory() { name: "web-1", inventoried_at: None }).await?;

    assert!(inventory_collector::is_stale(&server));

    let error = inventory_collector::collect(&mut server).await?.unwrap_err();

    assert_eq!(error.to_string(), "web-1 n'a pas fourni son inventaire à temps.");
    assert!(!inventory_collector::is_stale(&server));

    app.travel(59.minutes());
    assert!(!inventory_collector::is_stale(&server));

    app.travel(1.minute());
    assert!(inventory_collector::is_stale(&server));

    Ok(())
}

/// Asking apt is expensive: it is left alone while the files it reads are the same.
#[laravel::test]
async fn updates_are_only_asked_again_when_something_changed(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let mut server = Server::factory().create().await?;
    let stamp = |server: &Server| server.inventory.as_ref().unwrap().updates_stamp.clone();
    let count = |server: &Server| server.inventory.as_ref().unwrap().updates.as_ref().map(Vec::len);

    ssh.respond_to("known_updates=''", CommandResult::new(INVENTORY, 0));
    inventory_collector::collect(&mut server).await?.unwrap();
    assert_eq!((stamp(&server), count(&server)), (None, Some(2)));

    let known = format!("{INVENTORY}\n@@updates_stamp\n1234 56\n");
    ssh.forget_responses()
        .respond_to("known_updates=''", CommandResult::new(known, 0));
    inventory_collector::collect(&mut server).await?.unwrap();
    assert_eq!(stamp(&server).as_deref(), Some("1234 56"));

    let same = "@@hardware\nvendor=QEMU\n@@updates_stamp\n1234 56\n@@updates_same\n";
    ssh.forget_responses()
        .respond_to("known_updates='1234 56'", CommandResult::new(same, 0));
    inventory_collector::collect(&mut server).await?.unwrap();
    assert_eq!((stamp(&server).as_deref(), count(&server)), (Some("1234 56"), Some(2)));
    assert_eq!(server.metric("updates.pending"), Some(2.0));

    // apt did not answer: its stamp must not pass for an answer.
    let silent = "@@hardware\nvendor=QEMU\n@@updates_stamp\n99 9\n";
    ssh.forget_responses()
        .respond_to("section hardware", CommandResult::new(silent, 0));
    inventory_collector::collect(&mut server).await?.unwrap();
    assert_eq!((stamp(&server), count(&server)), (None, None));

    Ok(())
}

/// A server that stopped looking for updates would otherwise pass for up to date.
#[laravel::test]
async fn an_old_list_of_updates_is_said_to_be_incomplete(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let read = |read_at: i64| {
        ssh.forget_responses().respond_to(
            "section hardware",
            CommandResult::new(
                format!("@@hardware\nvendor=QEMU\n@@updates_read_at\n{read_at}\n@@updates_apt\n"),
                0,
            ),
        );

        app.post(format!("/servers/{}/inventory", server.id)).acting_as(&user)
    };
    let days_ago = |days: i64| (laravel::now() - (days * 24).hours()).timestamp().as_second();

    read(days_ago(2))
        .await
        .assert_see("Tout est à jour.")
        .assert_dont_see("Chercher et installer");
    read(days_ago(233))
        .await
        .assert_see("n'a pas cherché de mises à jour depuis 233 jours")
        .assert_see("Chercher et installer")
        .assert_dont_see("Tout est à jour.");
    read(0)
        .await
        .assert_see("n'a encore jamais cherché de mises à jour")
        .assert_dont_see("Tout est à jour.");

    Ok(())
}

#[laravel::test]
async fn a_package_manager_that_does_not_answer_keeps_the_last_count(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let mut server = Server::factory().create().await?;
    let mut metrics = server.metrics.0.clone();
    metrics.insert("updates.pending".to_owned(), 4.0);
    update!(server { metrics }).await?;

    ssh.respond_to("section hardware", CommandResult::new("@@hardware\nvendor=QEMU\n", 0));
    inventory_collector::collect(&mut server).await?.unwrap();

    assert_eq!(server.metric("updates.pending"), Some(4.0));

    ssh.forget_responses()
        .respond_to("section hardware", CommandResult::new("@@updates_apt\n", 0));
    inventory_collector::collect(&mut server).await?.unwrap();

    assert_eq!(server.metric("updates.pending"), Some(0.0));

    Ok(())
}
