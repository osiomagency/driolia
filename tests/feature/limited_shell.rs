//! The commands of the accounts that may not run them as root.

use laravel::model::{create, update};
use laravel::testing::prelude::*;
use std::process::Command;

use app::models::{CommandLog, CustomMetric, Permission, Role, ScheduledCommand, Server, User};
use app::services::command_guard::CommandLimits;
use app::support::rights::Rights;
use app::testing::fake_ssh;

/// What only the limited shell runs.
const LIMIT: &str = "setpriv --reuid=61100";

async fn account(permissions: &[Permission]) -> laravel::Result<User> {
    let role = Role::factory().allowing(permissions).create().await?;

    User::factory().with_role(&role).create().await
}

#[laravel::test]
async fn a_command_only_runs_as_root_with_the_permission(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let limited = account(&[Permission::RunCommands]).await?;
    let trusted = account(&[Permission::RunCommands, Permission::RunAsRoot]).await?;
    let admin = User::factory().create().await?;
    let command = "rm -rf '/var/www'";

    for user in [&limited, &trusted, &admin] {
        app.post(format!("/servers/{}/commands", server.id))
            .acting_as(user)
            .json(json!({ "command": command }))
            .await
            .assert_ok();
    }

    let commands = ssh.commands();
    assert_eq!(commands.len(), 3);
    assert!(commands[0].contains(LIMIT) && commands[0].contains("/var/www"));
    assert!(!commands[1].contains(LIMIT) && commands[1].contains("base64 -d"));
    assert_eq!(commands[2], command);
    // The history keeps what was written.
    assert_eq!(CommandLog::query().pluck(CommandLog::command).await?, [command; 3]);

    Ok(())
}

#[laravel::test]
async fn the_panel_goes_through_sudo_to_drop_the_rights(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = create!(Server::factory() { username: "deploy" }).await?;

    app.post(format!("/servers/{}/commands", server.id))
        .acting_as(&account(&[Permission::RunCommands]).await?)
        .json(json!({ "command": "id" }))
        .await
        .assert_ok();

    assert!(ssh.commands()[0].contains("exec sudo -n prlimit"));

    Ok(())
}

#[laravel::test]
async fn a_scheduled_command_has_the_rights_of_who_wrote_it(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = Server::factory().create().await?;
    let limited = account(&[Permission::ScheduleCommands]).await?;
    let admin = User::factory().create().await?;
    let scope = format!("server:{}", server.id);
    let form = [
        ("name", "Nettoyage"),
        ("command", "docker system prune -f"),
        ("scope", scope.as_str()),
        ("frequency", "daily"),
        ("time", "03:00"),
        ("weekday", "1"),
        ("month_day", "1"),
        ("is_enabled", "1"),
    ];

    app.post("/scheduled-commands")
        .acting_as(&limited)
        .form(form)
        .await
        .assert_valid(&[]);
    let mut command = ScheduledCommand::query().sole().await?;
    assert!(command.is_limited);
    update!(command {
        next_run_at: laravel::now()
    })
    .await?;
    app.command("commands:run").await.assert_successful();
    assert!(ssh.commands()[0].contains(LIMIT));

    // An administrator takes it over, then the first account changes it again.
    let path = format!("/scheduled-commands/{}", command.id);
    app.put(&path).acting_as(&admin).form(form).await.assert_valid(&[]);
    assert!(!command.fresh().await?.unwrap().is_limited);
    app.put(&path).acting_as(&limited).form(form).await.assert_valid(&[]);
    assert!(command.fresh().await?.unwrap().is_limited);

    Ok(())
}

#[laravel::test]
async fn a_custom_metric_has_the_rights_of_who_wrote_it(app: Application) -> laravel::Result<()> {
    let limited = account(&[Permission::ManageCustomMetrics]).await?;
    let admin = User::factory().create().await?;

    for (user, is_limited) in [(&limited, true), (&admin, false)] {
        app.post("/custom-metrics")
            .acting_as(user)
            .form([
                ("name", "Fichiers"),
                ("command", "ls / | wc -l"),
                ("unit", "count"),
                ("scope", "all"),
            ])
            .await
            .assert_valid(&[]);

        let metric = CustomMetric::query()
            .order_by(CustomMetric::id.desc())
            .first()
            .await?
            .unwrap();
        let script =
            app::monitoring::probe_script::extras(&Server::factory().create().await?, std::slice::from_ref(&metric));
        let script = script.split(' ').nth(1).map(|encoded| {
            use base64::prelude::*;

            String::from_utf8(BASE64_STANDARD.decode(encoded).unwrap()).unwrap()
        });

        assert_eq!(metric.is_limited, is_limited);
        assert_eq!(script.unwrap().contains(LIMIT), is_limited);
    }

    Ok(())
}

#[laravel::test]
async fn the_pages_say_that_the_commands_are_limited(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let limited = account(&[Permission::RunCommands]).await?;
    let admin = User::factory().create().await?;

    for path in [
        "/fleet".to_owned(),
        format!("/servers/{}?tab=terminal", server.id),
        format!("/servers/{}?tab=command", server.id),
    ] {
        app.get(&path)
            .acting_as(&limited)
            .await
            .assert_see("sous un compte sans droits")
            .assert_dont_see("Installer les mises à jour");
        app.get(&path)
            .acting_as(&admin)
            .await
            .assert_dont_see("sous un compte sans droits");
    }

    Ok(())
}

/// What the server would run for a role that may run commands as root, or None without bash here.
fn outcome(limits: &CommandLimits, server: &Server, command: &str) -> Option<(Option<i32>, String)> {
    // In a file: Windows cuts long arguments.
    let path = std::env::temp_dir().join(format!("driolia-guard-{}.sh", std::process::id()));
    std::fs::write(&path, limits.command(server, command)).ok()?;
    let output = Command::new("sh").arg(&path).output();
    std::fs::remove_file(&path).ok()?;
    let output = output.ok()?;
    let errors = String::from_utf8_lossy(&output.stderr).into_owned();

    (!errors.contains("Il manque bash")).then(|| {
        (
            output.status.code(),
            format!("{}{errors}", String::from_utf8_lossy(&output.stdout)),
        )
    })
}

#[laravel::test]
async fn the_dangerous_commands_of_a_role_are_refused_however_they_are_written(
    _app: Application,
) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let mut role = Role::factory()
        .allowing(&[Permission::RunCommands, Permission::RunAsRoot])
        .create()
        .await?;
    let limits = Rights::read(role.id).await?.command_limits();

    for command in [
        "rm -rf /tmp/driolia-absent",
        "/bin/rm /tmp/driolia-absent",
        r"r\m /tmp/driolia-absent",
        "x=rm; $x /tmp/driolia-absent",
        r#"A="b c" rm /tmp/driolia-absent"#,
        "echo /tmp/driolia-absent | xargs rm",
        "for i in 1; do (rm /tmp/driolia-absent); done",
        "find /tmp/driolia-absent -exec rm {} +",
        "sudo -n -u root rm /tmp/driolia-absent",
        "eval 'rm /tmp/driolia-absent'",
        "trap - DEBUG; rm /tmp/driolia-absent",
        "sh -c 'rm /tmp/driolia-absent'",
        "echo > /dev/sda99",
        "true && reboot",
    ] {
        let Some((code, printed)) = outcome(&limits, &server, command) else {
            return Ok(());
        };
        assert!(printed.contains("est bloqué pour ton rôle"), "{command}: {printed}");
        assert_eq!(code, Some(126), "{command}");
    }

    for (command, expected) in [
        ("echo rm -rf /", "rm -rf /\n"),
        ("for i in 1 2; do printf $i; done", "12"),
        ("x=$((2*3)); echo \"$x\" | cat", "6\n"),
        ("sudo() { echo \"$@\"; }; sudo du -si /", "du -si /\n"),
    ] {
        assert_eq!(outcome(&limits, &server, command), Some((Some(0), expected.to_owned())));
    }

    // A role may allow one of them, and refuse others.
    update!(role {
        allowed_commands: vec!["rm".to_owned()],
        blocked_commands: vec!["printf secret".to_owned()]
    })
    .await?;
    let limits = Rights::read(role.id).await?.command_limits();
    let refused = |command: &str| {
        outcome(&limits, &server, command).is_some_and(|(_, printed)| printed.contains("est bloqué pour ton rôle"))
    };
    assert!(!refused("rm /tmp/driolia-absent"));
    assert!(refused("rm --recursive /tmp/driolia-absent"));
    assert!(refused("printf secret") && !refused("printf public"));

    Ok(())
}

#[laravel::test]
async fn a_role_chooses_its_dangerous_commands(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    app.get("/roles/create")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("Commandes dangereuses")
        .assert_see("Contourner cette liste");

    let form = |added: &'static str| {
        [
            ("name", "Support"),
            ("reach", "all"),
            ("permissions[]", "run_commands"),
            ("lists_commands", "1"),
            ("refused_commands[]", "rm"),
            ("added_commands", added),
        ]
    };
    app.post("/roles")
        .acting_as(&admin)
        .form(form("wp db reset\n$(ls)"))
        .await
        .assert_invalid(&["added_commands"]);
    app.post("/roles")
        .acting_as(&admin)
        .form(form("wp db reset\n"))
        .await
        .assert_redirect_to("/roles");

    let role = Role::query().filter(Role::name.eq("Support")).sole().await?;
    assert_eq!(Rights::read(role.id).await?.refused_commands(), ["rm", "wp db reset"]);

    Ok(())
}

/// Otherwise an account could make itself a role that runs what its own refuses.
#[laravel::test]
async fn nobody_allows_a_command_that_their_own_role_refuses(app: Application) -> laravel::Result<()> {
    let mut own = Role::factory()
        .allowing(&[Permission::RunCommands, Permission::ManageRoles])
        .create()
        .await?;
    update!(own {
        allowed_commands: vec!["reboot".to_owned()],
        blocked_commands: vec!["wp db reset".to_owned()]
    })
    .await?;
    let user = User::factory().with_role(&own).create().await?;
    let form = [
        ("name", "Copie"),
        ("reach", "all"),
        ("permissions[]", "run_commands"),
        ("lists_commands", "1"),
    ];

    app.post("/roles")
        .acting_as(&user)
        .form(form)
        .await
        .assert_invalid(&["added_commands"]);
    app.post("/roles")
        .acting_as(&user)
        .form(
            form.into_iter()
                .chain([("added_commands", "wp db reset")])
                .collect::<Vec<_>>(),
        )
        .await
        .assert_redirect_to("/roles");

    let made = Role::query().filter(Role::name.eq("Copie")).sole().await?;
    assert_eq!(*made.allowed_commands, ["reboot"]);

    Ok(())
}
