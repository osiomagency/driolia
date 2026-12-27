use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{CommandLog, Inventory, Server, User};
use app::services::ssh::CommandResult;
use app::testing::fake_ssh;

#[laravel::test]
async fn installing_the_updates_streams_the_output_and_is_recorded(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to("apt-get", CommandResult::new("3 upgraded, 0 newly installed.\n", 0));
    let server = Server::factory().without_root().create().await?;
    let user = User::factory().create().await?;

    let response = app
        .post(format!("/servers/{}/updates", server.id))
        .acting_as(&user)
        .await;

    response.assert_ok();
    let output = response.text();
    assert!(output.starts_with("3 upgraded, 0 newly installed.\n"));
    assert!(output.contains(r#""exit_code":0"#));

    let log = CommandLog::query().sole().await?;
    assert_eq!((log.server_id, log.user_id), (server.id, Some(user.id)));
    assert!(log.command.starts_with("# Installer les mises à jour\n"));
    assert!(log.command.contains("nohup sudo -n sh -c '"));
    assert!(
        log.command.contains("Upgrade-Allow-New=true"),
        "a new kernel would be held back"
    );

    Ok(())
}

#[laravel::test]
async fn the_button_is_there_only_when_something_waits(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    for (updates, is_offered) in [(r#"[]"#, false), (UPDATES, true)] {
        let inventory: Inventory = serde_json::from_str(&format!(r#"{{ "updates": {updates} }}"#))?;
        let server = create!(Server::factory() { inventory, inventoried_at: laravel::now() }).await?;
        let page = app
            .get(format!("/servers/{}?tab=inventory", server.id))
            .acting_as(&user)
            .await;

        page.assert_ok();
        assert_eq!(page.text().contains("data-install-updates"), is_offered);
    }

    Ok(())
}

const UPDATES: &str = r#"[{ "name": "openssl", "current": "3.0.1", "available": "3.0.2", "security": true }]"#;
