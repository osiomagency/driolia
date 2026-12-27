//! A change that could cut the panel off from a server is only kept once the panel has come back.

use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{Server, User};
use app::services::guarded_change::{self, GuardedChange};
use app::services::ssh::{CommandResult, ServerConnectionError, ServerConnector};
use app::testing::fake_ssh;

fn change() -> GuardedChange {
    GuardedChange {
        label: "Fermer la porte".to_owned(),
        save: "cp /etc/porte \"$keep/porte\"".to_owned(),
        apply: "echo fermée > /etc/porte".to_owned(),
        undo: "cp \"$keep/porte\" /etc/porte".to_owned(),
    }
}

#[laravel::test]
async fn a_change_is_confirmed_through_a_second_connection(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;

    assert_eq!(guarded_change::run(&server, &user, &change()).await?, Ok(()));

    let commands = ssh.commands();
    assert_eq!(commands.len(), 2);
    assert!(commands[0].starts_with("# Fermer la porte\n"));
    let planned = commands[0].find("systemd-run").unwrap();
    assert!(
        planned < commands[0].find("echo fermée").unwrap(),
        "undoing is planned first"
    );
    assert!(commands[1].contains("plan.kept"));

    Ok(())
}

#[laravel::test]
async fn a_change_that_fails_is_not_confirmed(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to("Fermer la porte", CommandResult::new("Porte bloquée\n", 1));
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;

    let outcome = guarded_change::run(&server, &user, &change()).await?;

    assert!(outcome.unwrap_err().contains("Porte bloquée"));
    assert_eq!(ssh.commands().len(), 1);

    Ok(())
}

#[laravel::test]
async fn a_server_that_was_lost_is_left_to_undo_the_change(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.fail_on("Fermer la porte", ServerConnectionError::Failed("coupé".into()));
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;

    let outcome = guarded_change::run(&server, &user, &change()).await?;

    assert!(outcome.unwrap_err().contains("l'annule tout seul"));
    assert_eq!(
        ssh.commands().len(),
        1,
        "it is not told to keep a change it may not have finished"
    );

    Ok(())
}

/// Against a real Linux that `$SSH_TEST_KEY` opens as root and as `deploy`, on 127.0.0.1:$SSH_TEST_PORT.
/// It takes more than a minute: the server has to undo a change by itself.
#[laravel::test]
#[ignore = "needs a disposable Linux server, see SSH_TEST_PORT and SSH_TEST_KEY"]
async fn a_real_server_undoes_what_cuts_it_off(_app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let port: i64 = std::env::var("SSH_TEST_PORT").unwrap().parse().unwrap();
    let private_key = std::fs::read_to_string(std::env::var("SSH_TEST_KEY").unwrap())?;
    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let door = |label: &str, apply: &str| GuardedChange {
        label: label.to_owned(),
        save: "cp /etc/porte \"$keep/porte\"".to_owned(),
        apply: apply.to_owned(),
        undo: "cp \"$keep/porte\" /etc/porte; iptables -D INPUT -p tcp --dport 22 -j DROP 2>/dev/null".to_owned(),
    };
    let state = "cat /etc/porte; ls -d /run/driolia-undo-* 2>/dev/null; systemctl list-units --all --plain --no-legend 'driolia-undo-*'; true";

    for username in ["root", "deploy"] {
        let server = create!(Server::factory() {
            host: "127.0.0.1",
            port,
            username,
            private_key: private_key.clone(),
            host_key: None
        })
        .await?;
        let read = async || connector.run(&server, state, None, None).await.unwrap().output;
        let reset = "echo ouverte | sudo tee /etc/porte";
        connector.run(&server, reset, None, None).await.unwrap();

        // Kept, and nothing is left behind.
        let kept = door("Garder", "echo fermée > /etc/porte");
        assert_eq!(guarded_change::run(&server, &user, &kept).await?, Ok(()));
        assert_eq!(read().await, "fermée\n");

        // It fails halfway: undone at once.
        let failed = door("Rater", "echo cassée > /etc/porte\necho Impossible\nfalse\necho jamais");
        let reason = guarded_change::run(&server, &user, &failed).await?.unwrap_err();
        assert!(reason.contains("Impossible") && !reason.contains("jamais"), "{reason}");
        assert_eq!(read().await, "fermée\n");
    }

    // The door is really closed: the panel cannot come back, and the server opens it again.
    let server = create!(Server::factory() {
        host: "127.0.0.1",
        port,
        username: "root",
        private_key,
        host_key: None
    })
    .await?;
    let cut = door(
        "Couper",
        "echo coupée > /etc/porte\niptables -I INPUT -p tcp --dport 22 -j DROP",
    );
    let started_at = std::time::Instant::now();
    let reason = guarded_change::run(&server, &user, &cut).await?.unwrap_err();
    assert!(reason.contains("l'annule tout seul"), "{reason}");
    tokio::time::sleep(std::time::Duration::from_secs(66).saturating_sub(started_at.elapsed())).await;
    let output = connector.run(&server, state, None, None).await.unwrap().output;
    assert_eq!(output, "fermée\n");

    Ok(())
}
