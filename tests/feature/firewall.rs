//! The firewall tab of a server. The outputs come from a real Debian 13, see tests/fixtures.

use std::collections::BTreeSet;
use std::time::Duration;

use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{CommandLog, Permission, Role, Server, User};
use app::services::firewall::{self, Network, Protocol, Reading, Tool};
use app::services::guarded_change;
use app::services::ssh::{CommandResult, ServerConnectionError, ServerConnector};
use app::testing::{FakeServerConnector, fake_ssh};

const ACTIVE: &str = include_str!("../fixtures/firewall-active.txt");
const INACTIVE: &str = include_str!("../fixtures/firewall-inactive.txt");

/// What only the reading script holds, and only the script of a change.
const READING: &str = "section connection";
const CHANGE: &str = "driolia-undo";

const SSH_RULE: &str = "allow proto tcp from any to any port 22";

/// A server that gives this answer when its firewall is read, and accepts every change.
fn answering(app: &Application, output: &str) -> std::sync::Arc<FakeServerConnector> {
    let ssh = fake_ssh(app);

    ssh.respond_to(READING, CommandResult::new(output, 0));

    ssh
}

fn without_ufw(rest: &str) -> String {
    format!("{}\n{rest}\n=== end\n", INACTIVE.split("\n=== ufw\n").next().unwrap())
}

fn assert_nothing_changed(ssh: &FakeServerConnector) {
    let commands = ssh.commands();

    assert!(commands.iter().all(|command| command.contains(READING)), "{commands:?}");
}

#[laravel::test]
async fn the_tab_puts_together_what_listens_and_what_the_rules_say(app: Application) -> laravel::Result<()> {
    answering(&app, ACTIVE);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/firewall", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see("<html")
        .assert_see_text_in_order(&[
            "Le pare-feu est actif",
            "Ouvrir un port",
            "Tous les ports",
            "10.0.0.0/8",
            "22",
            "sshd",
            "utilisé par le panel",
            "80",
            "nginx",
            "Tout le monde",
            "Sauf 192.0.2.9",
            "sans effet, une règle plus ancienne passe avant",
            "8080",
            "python3",
            "25",
            "Rien n'écoute",
            "Bloqué",
            "60000 à 61000",
            "ports internes, hors d'atteinte du réseau",
            "Adresses bloquées",
            "198.51.100.0/24",
            "2001:db8:bad::1",
            "Autres règles",
            "ufw route allow in on enp0s2 out on docker0",
            "ufw 0.36.2",
            "Désactiver le pare-feu",
        ])
        .assert_dont_see("Docker passe à côté");

    Ok(())
}

#[laravel::test]
async fn an_inactive_firewall_offers_to_choose_what_stays_open(app: Application) -> laravel::Result<()> {
    answering(&app, INACTIVE);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/firewall", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Le pare-feu est inactif : tout ce qui écoute est joignable")
        .assert_see("la règle s'ajoute à l'activation")
        .assert_see_html(r#"<input type="checkbox" name="open[]" value="80/tcp" class="checkbox" checked>"#)
        .assert_see_html(r#"<input type="checkbox" name="open[]" value="5355/tcp" class="checkbox">"#)
        .assert_dont_see_html(r#"value="22/tcp""#)
        .assert_dont_see("Désactiver le pare-feu");

    Ok(())
}

#[laravel::test]
async fn a_server_with_an_agent_needs_no_open_port(app: Application) -> laravel::Result<()> {
    answering(&app, INACTIVE);
    let server = Server::factory().by_agent().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/firewall", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Activer")
        .assert_see("Le panel n'a besoin d'aucun port ouvert ici.")
        .assert_dont_see("utilisé par le panel")
        .assert_see_html(r#"value="22/tcp" class="checkbox" checked>"#);

    Ok(())
}

#[laravel::test]
async fn the_ports_of_docker_are_said_to_bypass_ufw(app: Application) -> laravel::Result<()> {
    let output = ACTIVE.replace(
        "\n=== ufw\n",
        "\n=== docker\n0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 6379/tcp\n127.0.0.1:9100->9100/tcp\n0.0.0.0:9443->443/tcp\n\n=== ufw\n",
    );
    answering(&app, &output);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/firewall", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Docker passe à côté d'ufw")
        .assert_see_text_in_order(&["8080", "publié par Docker, sans passer par ufw", "9443", "docker"])
        .assert_dont_see("9100")
        .assert_dont_see("6379");

    Ok(())
}

#[laravel::test]
async fn a_server_without_ufw_says_what_can_be_done(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;
    let see = async |output: &str| {
        answering(&app, output);
        app.get(format!("/servers/{}/firewall", server.id))
            .acting_as(&user)
            .await
    };

    see(&without_ufw(""))
        .await
        .assert_see("Aucun pare-feu géré par le panel")
        .assert_see("Tout ce qui écoute est joignable.")
        .assert_see("Installer ufw")
        .assert_dont_see("Ouvrir un port");

    see(&without_ufw("=== docker\n0.0.0.0:8080->80/tcp\n"))
        .await
        .assert_see("publié par Docker")
        .assert_dont_see("sans passer par ufw")
        .assert_dont_see("Docker passe à côté");

    see(&without_ufw(
        "=== iptables\n-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n",
    ))
    .await
    .assert_see("Ce serveur a déjà ses propres règles")
    .assert_see("Installer ufw à côté des règles de ce serveur ?")
    .assert_see("-A INPUT -p tcp --dport 22 -j ACCEPT")
    .assert_dont_see("Tout le monde");

    see(&without_ufw("=== iptables\n-P INPUT DROP\n")
        .replace("apt\n", "apt\niptables-persistent install ok installed\n"))
    .await
    .assert_see("iptables-persistent garde déjà les règles")
    .assert_dont_see("Installer ufw");

    see(&without_ufw(
        "=== firewalld\n2.3.1\npublic (default, active)\n  services: dhcpv6-client ssh\n",
    ))
    .await
    .assert_see("firewalld protège ce serveur")
    .assert_see("services: dhcpv6-client ssh")
    .assert_dont_see("Installer ufw")
    .assert_dont_see("Ouvrir un port");

    Ok(())
}

#[laravel::test]
async fn a_firewall_that_cannot_be_read_says_why(app: Application) -> laravel::Result<()> {
    let server = Server::factory().without_root().create().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/firewall", server.id);
    let ssh = fake_ssh(&app);

    ssh.respond_to(READING, CommandResult::new("sudo: a password is required\n", 1));
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Le panel n'a pas le droit de lire le pare-feu")
        .assert_see("deploy")
        .assert_dont_see("Activer");
    assert!(ssh.commands()[0].starts_with("sudo -n sh -c '"));

    ssh.forget_responses().fail_on(
        READING,
        ServerConnectionError::Failed("Impossible de joindre le serveur.".into()),
    );
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Impossible de joindre le serveur.")
        .assert_see("Réessayer");

    Ok(())
}

#[laravel::test]
async fn who_can_only_read_sees_no_button(app: Application) -> laravel::Result<()> {
    let ssh = answering(&app, ACTIVE);
    let server = Server::factory().create().await?;
    let role = Role::factory().allowing(&[Permission::ReadSecurity]).create().await?;
    let user = User::factory().with_role(&role).create().await?;
    let path = format!("/servers/{}/firewall", server.id);

    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Le pare-feu est actif")
        .assert_dont_see_html("<button")
        .assert_dont_see_html("<dialog");
    ssh.forget_responses()
        .respond_to(READING, CommandResult::new(without_ufw(""), 0));
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see("Installer ufw");

    let before = ssh.commands().len();
    app.put(&path)
        .acting_as(&user)
        .form([("action", "disable")])
        .await
        .assert_forbidden();
    app.post(format!("{path}/rules"))
        .acting_as(&user)
        .form([("kind", "block"), ("address", "203.0.113.4")])
        .await
        .assert_forbidden();
    app.delete(format!("{path}/rules"))
        .acting_as(&user)
        .form([("rule", SSH_RULE)])
        .await
        .assert_forbidden();
    assert_eq!(ssh.commands().len(), before);

    Ok(())
}

#[laravel::test]
async fn opening_a_port_is_a_guarded_change_kept_in_the_history(app: Application) -> laravel::Result<()> {
    let ssh = answering(&app, ACTIVE);
    let server = Server::factory().without_root().create().await?;
    let user = User::factory().create().await?;

    // The server already has this rule: the fake one cannot learn a new one.
    app.post(format!("/servers/{}/firewall/rules", server.id))
        .acting_as(&user)
        .form([
            ("kind", "open"),
            ("port", "5432"),
            ("protocol", "tcp"),
            ("audience", "address"),
            ("source", "2001:DB8:0::1/32"),
            ("comment", "l'équipe $(reboot)"),
        ])
        .await
        .assert_ok()
        .assert_see("Le port 5432 est ouvert à 2001:db8::/32.");

    let log = CommandLog::query().sole().await?;
    assert_eq!(log.user_id, Some(user.id));
    assert!(
        log.command
            .starts_with("# Ouvrir 5432 à 2001:db8::/32\nsudo -n sh -c '")
    );
    assert!(log.command.contains("ufw reload"), "it knows how to go back");
    assert_eq!(
        ssh.commands().iter().filter(|command| command.contains(CHANGE)).count(),
        2
    );

    Ok(())
}

#[laravel::test]
async fn a_change_that_does_not_show_is_not_announced(app: Application) -> laravel::Result<()> {
    answering(&app, ACTIVE);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.post(format!("/servers/{}/firewall/rules", server.id))
        .acting_as(&user)
        .form([("kind", "block"), ("address", "203.0.113.4")])
        .await
        .assert_ok()
        .assert_see("ce changement n'apparaît pas dans ses règles")
        .assert_dont_see("203.0.113.4 est bloquée");

    Ok(())
}

#[laravel::test]
async fn a_server_that_is_cut_off_says_it_undoes_the_change(app: Application) -> laravel::Result<()> {
    let ssh = answering(&app, INACTIVE);
    ssh.fail_on(CHANGE, ServerConnectionError::Failed("coupé".into()));
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.put(format!("/servers/{}/firewall", server.id))
        .acting_as(&user)
        .form([("action", "enable"), ("open[]", "80/tcp")])
        .await
        .assert_ok()
        .assert_see("Il l'annule tout seul en une minute");

    let change = ssh
        .commands()
        .into_iter()
        .find(|command| command.contains(CHANGE))
        .unwrap();
    let (ssh_rule, enabled) = (change.find("'22'"), change.find("ufw --force enable\n)"));
    assert!(ssh_rule.is_some() || change.contains(r"'\''22'\''"));
    assert!(enabled.is_some());

    Ok(())
}

#[laravel::test]
async fn hostile_input_never_reaches_the_server(app: Application) -> laravel::Result<()> {
    let ssh = answering(&app, ACTIVE);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/firewall", server.id);
    let send = async |fields: &[(&str, &str)]| {
        app.post(format!("{path}/rules"))
            .acting_as(&user)
            .form(fields.to_vec())
            .await
    };

    for port in [
        "",
        "0",
        "65536",
        "22; reboot",
        "$(reboot)",
        "80,443",
        "9:1",
        "-1",
        "http",
        "80\n22",
    ] {
        send(&[
            ("kind", "open"),
            ("port", port),
            ("protocol", "tcp"),
            ("audience", "everyone"),
        ])
        .await
        .assert_status(422)
        .assert_header("HX-Retarget", "#open-port-form")
        .assert_see("Écris un port de 1 à 65535")
        .assert_dont_see("Adresses bloquées");
    }

    for address in [
        "",
        "any",
        "203.0.113.4; reboot",
        "203.0.113.4/33",
        "`id`",
        "exemple.fr",
        "0.0.0.0/0",
        "::/0",
    ] {
        send(&[("kind", "block"), ("address", address)])
            .await
            .assert_status(422)
            .assert_header("HX-Retarget", "#block-address-form")
            .assert_see("text-bad");
        send(&[
            ("kind", "open"),
            ("port", "80"),
            ("protocol", "tcp"),
            ("audience", "address"),
            ("source", address),
        ])
        .await
        .assert_status(422);
    }

    send(&[("kind", "block"), ("address", "203.0.113.4"), ("comment", "a\nb")])
        .await
        .assert_status(422)
        .assert_see("tient sur une ligne");
    send(&[
        ("kind", "open"),
        ("port", "80"),
        ("protocol", "icmp"),
        ("audience", "everyone"),
    ])
    .await
    .assert_status(422);
    send(&[("kind", "flush")]).await.assert_invalid(&["kind"]);

    for open in ["22", "80/tcp; reboot", "80-90/tcp", "80/icmp"] {
        app.put(&path)
            .acting_as(&user)
            .form([("action", "enable"), ("open[]", open)])
            .await
            .assert_invalid(&["open.0"]);
    }
    app.put(&path)
        .acting_as(&user)
        .form([("action", "reset")])
        .await
        .assert_invalid(&["action"]);

    ssh.assert_nothing_ran();

    Ok(())
}

#[laravel::test]
async fn the_panel_does_not_cut_itself_off(app: Application) -> laravel::Result<()> {
    let only_ssh = INACTIVE.replace("Status: inactive", "Status: active").replace(
        "=== ufw-rules\n",
        "=== ufw-rules\nallow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n",
    );
    let ssh = answering(&app, &only_ssh);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/firewall", server.id);

    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("utilisé par le panel")
        .assert_dont_see("Fermer le port 22");
    app.delete(format!("{path}/rules"))
        .acting_as(&user)
        .form([("rule", SSH_RULE)])
        .await
        .assert_ok()
        .assert_see("sans cette règle, il serait coupé");

    for address in ["10.0.2.2", "10.0.2.0/24"] {
        app.post(format!("{path}/rules"))
            .acting_as(&user)
            .form([("kind", "block"), ("address", address)])
            .await
            .assert_status(422)
            .assert_see("Le panel se connecte à ce serveur depuis 10.0.2.2")
            .assert_see_html(&format!(r#"value="{address}""#));
    }

    assert_nothing_changed(&ssh);

    Ok(())
}

#[laravel::test]
async fn a_rule_is_removed_by_what_it_says_never_by_its_number(app: Application) -> laravel::Result<()> {
    let ssh = answering(&app, ACTIVE);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    for (rule, answer) in [
        ("4", "Cette règle n'existe plus sur le serveur."),
        (
            "allow proto tcp from any to any port 23",
            "Cette règle n'existe plus sur le serveur.",
        ),
        ("allow out from any to any port 53", "elle a été écrite à la main"),
    ] {
        app.delete(format!("/servers/{}/firewall/rules", server.id))
            .acting_as(&user)
            .form([("rule", rule)])
            .await
            .assert_ok()
            .assert_see(answer);
    }
    assert_nothing_changed(&ssh);

    app.delete(format!("/servers/{}/firewall/rules", server.id))
        .acting_as(&user)
        .form([("rule", "allow from any to any app 'Nginx Full'")])
        .await
        .assert_ok();
    assert!(
        CommandLog::query()
            .sole()
            .await?
            .command
            .starts_with("# Retirer la règle allow from any to any app 'Nginx Full'")
    );

    Ok(())
}

#[laravel::test]
async fn installing_ufw_leaves_it_inactive_and_never_replaces_other_rules(app: Application) -> laravel::Result<()> {
    let ssh = answering(&app, &without_ufw(""));
    ssh.respond_to(
        "install ufw",
        CommandResult::new("E: Unable to locate package ufw\n", 100),
    );
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/firewall", server.id);
    let install = async || app.put(&path).acting_as(&user).form([("action", "install")]).await;

    install()
        .await
        .assert_ok()
        .assert_see("ufw n'a pas pu être installé : E: Unable to locate package ufw");
    let log = CommandLog::query().sole().await?;
    assert!(log.command.starts_with("# Installer ufw\n"));
    assert!(log.command.contains("--no-remove"));
    assert!(log.command.contains("ENABLED=no"));

    ssh.forget_responses()
        .respond_to(READING, CommandResult::new(ACTIVE, 0));
    install().await.assert_ok().assert_see("ufw est déjà installé.");
    assert_eq!(CommandLog::query().count().await?, 1);

    Ok(())
}

#[laravel::test]
async fn text_from_the_server_is_only_text(app: Application) -> laravel::Result<()> {
    let hostile = ACTIVE
        .replace(r#"("python3""#, r#"("<script>x</script>""#)
        .replace(
            "=== ufw-files\n",
            "=== ufw-files\nbefore.rules > <img src=x onerror=alert(1)>\n",
        )
        .replace(
            "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in",
            "allow tcp 23 0.0.0.0/0 any 0.0.0.0/0 '\"><script>y</script> - in",
        );
    answering(&app, &hostile);
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/firewall", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see_html("<script>")
        .assert_dont_see_html("<img")
        .assert_see("<script>x</script>");

    Ok(())
}

/// Against a real Debian that `$SSH_TEST_KEY` opens as root and as `deploy`, on 127.0.0.1:$SSH_TEST_PORT, with
/// ufw installed. Its rules are lost. It takes six minutes: the server has to undo four changes by itself.
#[laravel::test]
#[ignore = "needs a disposable Debian with ufw, see SSH_TEST_PORT and SSH_TEST_KEY"]
async fn a_real_ufw_changes_and_goes_back(_app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let port: i64 = std::env::var("SSH_TEST_PORT").unwrap().parse().unwrap();
    let private_key = std::fs::read_to_string(std::env::var("SSH_TEST_KEY").unwrap())?;
    let connector = laravel::resolve::<dyn ServerConnector>().await?;

    for username in ["root", "deploy"] {
        let server = create!(Server::factory() {
            host: "127.0.0.1",
            port,
            username,
            private_key: private_key.clone(),
            host_key: None
        })
        .await?;
        let run = async |command: &str| {
            let command = format!("sudo -n sh -c '{command}'");

            connector.run(&server, &command, None, None).await.unwrap().output
        };
        let read = async || -> laravel::Result<Reading> { Ok(firewall::read(&server).await?.unwrap()) };
        // Files, owners and dates included, and what the kernel applies.
        let state = async || {
            run(
                "cd /etc; tail -n 99 ufw/*.rules ufw/ufw.conf default/ufw | sha256sum; stat -c \"%n %a %U %Y\" ufw/*.rules ufw/ufw.conf default/ufw; ufw status verbose; iptables -S; ip6tables -S; ls /run | grep driolia",
            )
            .await
        };

        run("ufw --force disable; ufw --force reset; rm -f /etc/ufw/*.rules.20*; ufw --force enable; ufw --force disable").await;

        for is_active in [false, true] {
            if is_active {
                let plan = read().await?.enable(&BTreeSet::new()).unwrap();
                firewall::make(&server, &user, &plan).await?.unwrap();
            }

            for command in [
                "limit 2222/tcp",
                "allow 80,443/tcp",
                "allow 8080",
                "allow 60000:61000/udp",
                "allow log 8443/tcp",
                "allow OpenSSH",
                "allow from 10.9.0.0/16",
                "reject 25/tcp",
                "deny from 2001:db8::5/64",
            ] {
                run(&format!("ufw {command}")).await;
            }

            let before = state().await;
            let cut = firewall::guarded(
                "Couper",
                &[
                    "ufw prepend deny proto tcp from any to any port 22".to_owned(),
                    "ufw --force enable".to_owned(),
                ],
            );
            let started_at = std::time::Instant::now();
            let reason = guarded_change::run(&server, &user, &cut).await?.unwrap_err();
            assert!(reason.contains("l'annule tout seul"), "{reason}");
            tokio::time::sleep(Duration::from_secs(68).saturating_sub(started_at.elapsed())).await;
            assert_eq!(state().await, before, "{username}, active: {is_active}");

            // A change that stops halfway is undone at once, turning it off included.
            for commands in [
                ["ufw --force disable", "ufw allow nimporte quoi"],
                ["ufw --force enable", "false"],
            ] {
                let failed = firewall::guarded("Rater", &commands.map(str::to_owned));
                guarded_change::run(&server, &user, &failed).await?.unwrap_err();
                assert_eq!(state().await, before, "{username}, active: {is_active}, {commands:?}");
            }

            // ufw recognises every rule under the name the panel gives it.
            let blocked: Network = "10.9.0.0/16".parse().unwrap();
            let plan = read().await?.block(blocked, Some("l'intrus")).unwrap();
            let reading = firewall::make(&server, &user, &plan).await?.unwrap();
            let Tool::Ufw(ufw) = &reading.tool else {
                panic!("ufw is there");
            };
            assert_eq!(ufw.rules[0].name(), "deny from 10.9.0.0/16 to any");
            assert_eq!(ufw.rules[0].comment.as_deref(), Some("l’intrus"));

            let mut refused = Vec::new();
            for name in ufw.rules.iter().map(|rule| rule.name()).collect::<Vec<_>>() {
                match read().await?.remove(&name) {
                    Ok(plan) => {
                        firewall::make(&server, &user, &plan).await?.unwrap();
                    }
                    Err(refusal) => {
                        assert!(refusal.contains("coupé"), "{name}: {refusal}");
                        refused.push(name);
                    }
                }
            }
            // The last rule that lets the panel in stays, whether the firewall is on or not.
            assert_eq!(refused, ["allow from any to any app OpenSSH"]);

            let plan = read()
                .await?
                .open(
                    "70-75".parse().unwrap(),
                    Protocol::Any,
                    None,
                    Some("a \"b\" $(id) `id` \\ é"),
                )
                .unwrap();
            let reading = firewall::make(&server, &user, &plan).await?.unwrap();
            let Tool::Ufw(ufw) = &reading.tool else {
                panic!("ufw is there");
            };
            let left: Vec<_> = ufw.rules.iter().map(|rule| rule.name()).collect();
            let opened = [
                "allow proto tcp from any to any port 70:75",
                "allow proto udp from any to any port 70:75",
            ];
            assert_eq!(left[left.len() - 2..], opened);
            assert_eq!(left.len(), 3, "{left:?}");
            assert_eq!(
                ufw.rules.last().unwrap().comment.as_deref(),
                Some("a \"b\" $(id) `id` \\ é")
            );

            for name in opened {
                let plan = read().await?.remove(name).unwrap();
                firewall::make(&server, &user, &plan).await?.unwrap();
            }
        }

        let plan = read().await?.disable().unwrap();
        firewall::make(&server, &user, &plan).await?.unwrap();
    }

    Ok(())
}
