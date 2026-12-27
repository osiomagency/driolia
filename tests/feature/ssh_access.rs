//! The tab "Accès SSH" of a server: who can sign in, how, and who has been thrown out.

use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{CommandLog, Connection, Permission, Role, Server, User};
use app::services::guarded_change;
use app::services::ssh::{CommandResult, ServerConnectionError, ServerConnector};
use app::services::ssh_access::public_key::NewKey;
use app::services::ssh_access::report::{Fail2banState, Report};
use app::services::ssh_access::sign_in_rules::{PasswordRule, RootRule, SignInRules};
use app::services::ssh_access::{self, addition, fail2ban, locked_out, panel_key, removal, rules_change};
use app::testing::{FakeServerConnector, fake_ssh};

/// What the script of the panel answered on a Debian 13: root and deploy have keys, nina a password only, and a
/// `Match` block refuses passwords to deploy.
const OUTPUT: &str = include_str!("../fixtures/ssh-access-output.txt");
const KEYS: &str = include_str!("../fixtures/ssh-public-keys.txt");

/// The keys of the panel in `OUTPUT`, for root and for deploy.
const ROOT_PANEL_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE9TpqaZX4A2LOCQlQLCeR1m1ohPqbfGY1tpwLtH8Vft driolia-panel";
const DEPLOY_PANEL_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILYcTGghcaed4ZKBGIuH77DmmqVbMlfGRaizJelkjIcc driolia-panel";

/// The key "laptop de test" of deploy.
const LAPTOP: &str = "SHA256:ESxbv2YUx91ivNqySepSVf+TiOzLF77YaqRmE2l28gE";

const KEYS_ONLY: SignInRules = SignInRules {
    passwords: PasswordRule::Refused,
    root: RootRule::KeyOnly,
};

fn report() -> Report {
    Report::parse(OUTPUT).unwrap()
}

/// A key that no account has.
fn new_key() -> &'static str {
    KEYS.lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(_, key)| key)
        .find(|key| key.ends_with("tablette"))
        .unwrap()
}

async fn root_server() -> laravel::Result<Server> {
    create!(Server::factory() { public_key: ROOT_PANEL_KEY }).await
}

async fn deploy_server() -> laravel::Result<Server> {
    create!(Server::factory().without_root() { public_key: DEPLOY_PANEL_KEY }).await
}

fn answer(ssh: &FakeServerConnector, output: &str) {
    ssh.respond_to("read_accounts()", CommandResult::new(output, 0));
}

fn encoded(text: &str) -> String {
    use base64::Engine;

    base64::prelude::BASE64_STANDARD.encode(text)
}

#[laravel::test]
async fn the_panel_shows_who_can_get_in(app: Application) -> laravel::Result<()> {
    answer(&fake_ssh(&app), OUTPUT);
    let server = root_server().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/ssh", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see("<html")
        .assert_see_text_in_order(&[
            "Les mots de passe sont acceptés",
            "deviner celui de nina.",
            "Exiger une clé",
            "Clés autorisées",
            "Ajouter une clé",
            "root",
            "entre par clé",
            "essai",
            "ED25519",
            "driolia-panel",
            "panel",
            "deploy",
            "ci-deploiement",
            "limitée",
            r#"from="10.0.0.0/8,192.168.1.5",command="/usr/bin/rrsync -ro /srv",no-pty"#,
            "RSA 3072",
            "vieille-cle",
            "faible",
            "Une ligne de /home/deploy/.ssh/authorized_keys est illisible",
            "nina",
            "entre par mot de passe",
            "Aucune clé.",
            "backup2",
            "ne peut pas entrer",
            "Règles de connexion",
            "Adresses bannies",
            "2 connexions ratées",
            "il passe par nftables, absent de ce serveur",
            "Réparer fail2ban",
            "203.0.113.9",
            "Débloquer",
            "Port",
            "22",
            "Sessions ouvertes",
            "nina",
            "10.0.2.2",
            "Dernières connexions",
            "mot de passe",
            "clé laptop de test",
        ])
        .assert_see(LAPTOP);

    Ok(())
}

#[laravel::test]
async fn reading_goes_through_sudo_and_is_not_recorded(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    answer(&ssh, OUTPUT);
    let server = deploy_server().await?;
    let user = User::factory().create().await?;

    app.get(format!("/servers/{}/ssh", server.id))
        .acting_as(&user)
        .await
        .assert_ok();

    let commands = ssh.commands();
    assert_eq!(commands.len(), 1);
    assert!(commands[0].starts_with("sudo -n sh -c '"));
    assert!(commands[0].ends_with(&format!(
        r#"' driolia "$SSH_CONNECTION" "$XDG_SESSION_ID" 'deploy' '{}'"#,
        panel_key(&server).unwrap()
    )));
    assert_eq!(CommandLog::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn a_server_that_cannot_be_read_says_why(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = root_server().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/ssh", server.id);

    ssh.respond_to(
        "read_accounts()",
        CommandResult::new("sudo: a password is required\n", 1),
    );
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("sudo: a password is required")
        .assert_dont_see("Ajouter une clé");

    ssh.forget_responses().fail_on(
        "read_accounts()",
        ServerConnectionError::Failed("Impossible de joindre le serveur.".into()),
    );
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Impossible de joindre le serveur.");

    // The answer was cut before its end.
    ssh.forget_responses();
    answer(&ssh, OUTPUT.strip_suffix("done\n").unwrap());
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("n'a pas répondu en entier")
        .assert_dont_see("nina");

    Ok(())
}

#[laravel::test]
async fn a_server_without_sshd_or_with_a_broken_one_is_told_apart(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = root_server().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/ssh", server.id);

    answer(&ssh, "client \nfail2ban missing\ndone\n");
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("SSH n'est pas installé sur ce serveur")
        .assert_dont_see("Fail2ban n'est pas installé")
        .assert_dont_see("Ajouter une clé");

    ssh.forget_responses();
    let problem = encoded("/etc/ssh/sshd_config: line 3: Bad configuration option: <b>Prot</b>\u{1b}[31m");
    answer(
        &ssh,
        &format!("client \nsshd\nproblem {problem}\nfail2ban stopped\ntool systemd\ntool nft\ndone\n"),
    );
    app.get(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("La configuration de SSH est invalide")
        .assert_see_html("&lt;b&gt;Prot")
        .assert_see("Démarrer fail2ban")
        .assert_dont_see("Ajouter une clé");

    Ok(())
}

#[laravel::test]
async fn what_an_account_writes_in_its_keys_stays_text(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = root_server().await?;
    let user = User::factory().create().await?;
    let key = new_key().trim_end_matches("tablette");
    let file = format!(
        "command=\"</code><script>alert(1)</script>\" {key}x' onclick='alert(1)' \"><img src=x>\u{1b}[2J\u{202e}\n\
         account root 0 set\ndone\n"
    );
    let output = format!(
        "client \nsshd\naccount eve 1001 locked\nrules {}\nfile file {} {}\nfail2ban missing\ndone\n",
        encoded("port 22\npubkeyauthentication yes\npasswordauthentication no\npermitrootlogin no\n"),
        encoded("/home/eve/.ssh/authorized_keys"),
        encoded(&file)
    );
    answer(&ssh, &output);

    app.get(format!("/servers/{}/ssh", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see_html("<script>")
        .assert_dont_see_html("<img")
        .assert_dont_see_html("' onclick='")
        .assert_dont_see_html("\u{1b}")
        .assert_dont_see_html("\u{202e}")
        .assert_see("2 lignes de /home/eve/.ssh/authorized_keys sont illisibles");

    Ok(())
}

#[laravel::test]
async fn a_role_that_only_reads_has_no_button(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    answer(&ssh, OUTPUT);
    let server = root_server().await?;
    let role = Role::factory().allowing(&[Permission::ReadSecurity]).create().await?;
    let reader = User::factory().with_role(&role).create().await?;
    let path = format!("/servers/{}/ssh", server.id);

    app.get(&path)
        .acting_as(&reader)
        .await
        .assert_ok()
        .assert_see("ci-deploiement")
        .assert_see("Quelqu'un qui gère les accès SSH peut le réparer.")
        .assert_dont_see("Exiger une clé")
        .assert_dont_see("Ajouter une clé")
        .assert_dont_see("Débloquer 203")
        .assert_dont_see_html("hx-post")
        .assert_dont_see_html("hx-put")
        .assert_dont_see_html("<dialog");

    for request in [
        app.put(&path).form([("passwords", "refused")]),
        app.post(format!("{path}/keys")).form([("account", "root")]),
        app.delete(format!("{path}/keys")).form([("account", "root")]),
        app.post(format!("{path}/bans")).form([("address", "203.0.113.4")]),
        app.delete(format!("{path}/bans")).form([("address", "203.0.113.4")]),
        app.post(format!("{path}/fail2ban")),
    ] {
        request.acting_as(&reader).await.assert_forbidden();
    }

    assert_eq!(ssh.commands().len(), 1);

    Ok(())
}

#[laravel::test]
async fn refusing_passwords_names_who_would_be_locked_out_before_doing_it(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    answer(&ssh, OUTPUT);
    let server = root_server().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/ssh", server.id);

    app.put(&path)
        .acting_as(&user)
        .form([("passwords", "refused")])
        .await
        .assert_ok()
        .assert_see("Le compte nina n'a pas de clé personnelle.")
        .assert_see("Continuer quand même");
    assert!(ssh.commands().iter().all(|command| command.contains("read_accounts()")));

    app.put(&path)
        .acting_as(&user)
        .form([("passwords", "refused"), ("root", "key_only"), ("is_confirmed", "true")])
        .await
        .assert_ok()
        .assert_see("Les règles de connexion ont changé.");

    let commands = ssh.commands();
    let change = commands
        .iter()
        .find(|command| command.starts_with("# Changer"))
        .unwrap();
    assert!(
        change
            .contains("PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password")
    );
    assert!(change.contains("/etc/ssh/sshd_config.d/00-driolia.conf"));
    assert!(change.find("sshd -t").unwrap() < change.find("reload_sshd ||").unwrap());
    assert!(
        commands.iter().any(|command| command.contains("plan.kept")),
        "confirmed"
    );

    Ok(())
}

#[laravel::test]
async fn a_rule_that_does_not_take_effect_is_explained(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    answer(&ssh, OUTPUT);
    ssh.respond_to(
        "# Changer",
        CommandResult::new("Le réglage n'a pas pris : pour nina\n", 1),
    );
    let server = root_server().await?;
    let user = User::factory().create().await?;

    app.put(format!("/servers/{}/ssh", server.id))
        .acting_as(&user)
        .form([("passwords", "refused"), ("is_confirmed", "true")])
        .await
        .assert_ok()
        .assert_see("Le réglage n'a pas pris : pour nina")
        .assert_dont_see("ont changé");

    Ok(())
}

#[laravel::test]
async fn root_cannot_be_refused_where_the_panel_is_root(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    answer(&ssh, OUTPUT);
    let server = root_server().await?;
    let user = User::factory().create().await?;

    app.put(format!("/servers/{}/ssh", server.id))
        .acting_as(&user)
        .form([("passwords", "accepted"), ("root", "refused"), ("is_confirmed", "true")])
        .await
        .assert_ok()
        .assert_see("Le panel se connecte en root");
    assert!(ssh.commands().iter().all(|command| command.contains("read_accounts()")));

    Ok(())
}

#[laravel::test]
async fn the_rules_never_cut_the_panel(_app: Application) -> laravel::Result<()> {
    let root = root_server().await?;
    let mut deploy = deploy_server().await?;
    let refuse_root = SignInRules {
        root: RootRule::Refused,
        ..KEYS_ONLY
    };
    let refusal = |server: &Server, rules| rules_change(server, &report(), rules).err().unwrap();

    assert!(rules_change(&root, &report(), KEYS_ONLY).is_ok());
    assert!(refusal(&root, refuse_root).contains("se connecte en root"));
    assert!(rules_change(&deploy, &report(), refuse_root).is_ok());

    // The key of the panel is no longer among those of its account.
    deploy.public_key = ROOT_PANEL_KEY.to_owned();
    assert!(refusal(&deploy, KEYS_ONLY).contains("La clé du panel n'est pas"));

    // A rule that is never offered.
    let forced = SignInRules {
        root: RootRule::ForcedCommands,
        ..KEYS_ONLY
    };
    assert!(refusal(&deploy, forced).contains("ne se choisit pas"));

    // The panel cannot tell what its file would do there.
    let mut unusual = report();
    unusual.main_config = "PasswordAuthentication yes\n".to_owned();
    let refusal = rules_change(&root, &unusual, KEYS_ONLY).err().unwrap();
    assert!(refusal.contains("ne lit pas le dossier"), "{refusal}");

    Ok(())
}

#[laravel::test]
async fn behind_an_agent_somebody_must_still_be_able_to_get_in(_app: Application) -> laravel::Result<()> {
    let mut server = root_server().await?;
    server.connection = Connection::Agent;
    let refuse_root = SignInRules {
        root: RootRule::Refused,
        ..KEYS_ONLY
    };

    assert!(
        rules_change(&server, &report(), refuse_root).is_ok(),
        "deploy keeps its key"
    );

    let mut lonely = report();
    lonely.accounts.retain(|account| account.name == "nina");
    let refusal = rules_change(&server, &lonely, KEYS_ONLY).err().unwrap();
    assert!(refusal.contains("Plus personne"), "{refusal}");

    Ok(())
}

#[laravel::test]
async fn the_key_of_the_panel_does_not_count_as_a_way_in(_app: Application) -> laravel::Result<()> {
    let server = root_server().await?;
    assert_eq!(locked_out(&server, &report(), KEYS_ONLY), ["nina"]);

    let only_panel_key = OUTPUT.replace(
        "account nina 1001 set\n",
        &format!(
            "account nina 1001 set\nfile file {} {}\n",
            encoded("/home/nina/.ssh/authorized_keys"),
            encoded(ROOT_PANEL_KEY)
        ),
    );
    let report = Report::parse(&only_panel_key).unwrap();
    assert_eq!(report.account("nina").unwrap().keys().count(), 1);
    assert_eq!(locked_out(&server, &report, KEYS_ONLY), ["nina"]);

    Ok(())
}

#[laravel::test]
async fn a_pasted_key_is_added_and_the_change_recorded(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    answer(&ssh, OUTPUT);
    let server = root_server().await?;
    let user = User::factory().create().await?;

    app.post(format!("/servers/{}/ssh/keys", server.id))
        .acting_as(&user)
        .form([("account", "nina"), ("public_key", &format!("  {}\n", new_key()))])
        .await
        .assert_ok()
        .assert_header_missing("HX-Retarget")
        .assert_see("nina peut entrer avec cette clé.");

    let log = CommandLog::query().sole().await?;
    assert!(log.command.starts_with("# Ajouter une clé SSH à nina\n"));
    assert!(log.command.contains(new_key()));
    assert_eq!(log.user_id, Some(user.id));

    Ok(())
}

#[laravel::test]
async fn a_refused_key_leaves_the_dialog_open(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    answer(&ssh, OUTPUT);
    let server = root_server().await?;
    let user = User::factory().create().await?;
    let known = KEYS.lines().next().unwrap().split_once('\t').unwrap().1;

    for (account, key, reason) in [
        ("deploy", "", "Colle une clé publique."),
        ("deploy", "bonjour", "pas une clé publique SSH"),
        (
            "deploy",
            known,
            "déjà autorisée pour deploy sous le nom « laptop de test »",
        ),
        ("nobody", new_key(), "Ce compte n'existe pas"),
        ("deploy; reboot", new_key(), "Ce compte n'existe pas"),
        ("", new_key(), "Ce compte n'existe pas"),
    ] {
        app.post(format!("/servers/{}/ssh/keys", server.id))
            .acting_as(&user)
            .form([("account", account), ("public_key", key)])
            .await
            .assert_ok()
            .assert_header("HX-Retarget", "#ssh-key-refusal")
            .assert_see(reason)
            .assert_dont_see("textarea");
    }

    assert_eq!(CommandLog::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn a_private_key_goes_nowhere(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let server = root_server().await?;
    let user = User::factory().create().await?;
    let secret = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB";

    app.post(format!("/servers/{}/ssh/keys", server.id))
        .acting_as(&user)
        .form([
            ("account", "root"),
            (
                "public_key",
                &format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{secret}\n-----END OPENSSH PRIVATE KEY-----"),
            ),
        ])
        .await
        .assert_ok()
        .assert_see("C'est une clé privée")
        .assert_see_html("hx-swap-oob")
        .assert_dont_see(secret)
        .assert_dont_see("BEGIN");

    ssh.assert_nothing_ran();
    assert_eq!(CommandLog::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn a_file_reached_through_a_link_is_not_written(_app: Application) -> laravel::Result<()> {
    let server = root_server().await?;
    let linked = Report::parse(&OUTPUT.replace("file file L2hvbWUvZGVwbG95", "file link L2hvbWUvZGVwbG95")).unwrap();
    let key = NewKey::parse(new_key()).unwrap();

    let refusal = addition(&linked, "deploy", &key).err().unwrap();
    assert!(refusal.contains("lien symbolique"), "{refusal}");
    let refusal = removal(&server, &linked, "deploy", LAPTOP).err().unwrap();
    assert!(refusal.contains("lien symbolique"), "{refusal}");

    Ok(())
}

#[laravel::test]
async fn a_key_is_removed_by_its_line_from_the_file_that_was_read(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    answer(&ssh, OUTPUT);
    let server = root_server().await?;
    let user = User::factory().create().await?;
    let change = removal(&server, &report(), "deploy", LAPTOP).unwrap();
    let checksum = report().account("deploy").unwrap().files[0].checksum().unwrap();
    let ending = format!("'/home/deploy/.ssh/authorized_keys' remove {checksum} '4d' 600");
    assert!(change.apply.ends_with(&ending));

    app.delete(format!("/servers/{}/ssh/keys", server.id))
        .acting_as(&user)
        .form([("account", "deploy"), ("fingerprint", LAPTOP)])
        .await
        .assert_ok()
        .assert_see("La clé n'ouvre plus le compte deploy.");

    assert!(removal(&server, &report(), "nina", LAPTOP).is_err());
    assert!(removal(&server, &report(), "deploy", "SHA256:ESxbv2YUx91").is_err());

    Ok(())
}

#[laravel::test]
async fn the_key_of_the_panel_cannot_be_removed(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    answer(&ssh, OUTPUT);
    let mut server = root_server().await?;
    let user = User::factory().create().await?;
    let fingerprint = panel_key(&server).unwrap();

    app.delete(format!("/servers/{}/ssh/keys", server.id))
        .acting_as(&user)
        .form([("account", "root"), ("fingerprint", fingerprint.as_str())])
        .await
        .assert_ok()
        .assert_see("C'est la clé du panel");
    assert_eq!(CommandLog::query().count().await?, 0);

    // Behind an agent it is only a leftover, that the settings of the server say to remove.
    server.connection = Connection::Agent;
    assert!(removal(&server, &report(), "root", &fingerprint).is_ok());
    assert!(!ssh_access::is_locked(&server, &fingerprint));

    Ok(())
}

#[laravel::test]
async fn an_address_is_banned_unless_it_would_cut_somebody_useful(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let working = OUTPUT.replace("tool iptables\n", "tool iptables\ntool nft\n");
    answer(&ssh, &working);
    let server = root_server().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/ssh/bans", server.id);

    for (address, reason) in [
        ("", "Indique une adresse IP."),
        ("$(reboot)", "Ce n'est pas une adresse IP"),
        ("203.0.113.0/24", "une adresse à la fois"),
        ("10.0.2.2", "C'est l'adresse du panel"),
        ("::ffff:10.0.2.2", "C'est l'adresse du panel"),
        ("203.0.113.9", "déjà bannie"),
    ] {
        app.post(&path)
            .acting_as(&user)
            .form([("address", address)])
            .await
            .assert_ok()
            .assert_header("HX-Retarget", "#ssh-ban-refusal")
            .assert_see(reason);
    }
    assert_eq!(CommandLog::query().count().await?, 0);

    app.post(&path)
        .acting_as(&user)
        .form([("address", "203.0.113.44")])
        .await
        .assert_ok()
        .assert_see("203.0.113.44 ne peut plus joindre SSH.");
    let log = CommandLog::query().sole().await?;
    assert!(log.command.contains("set sshd banip"));

    app.delete(&path)
        .acting_as(&user)
        .form([("address", "203.0.113.9")])
        .await
        .assert_ok()
        .assert_see("203.0.113.9 peut de nouveau joindre SSH.");
    ssh.assert_ran("# Débloquer l'adresse 203.0.113.9 sur SSH\nfail2ban-client set sshd unbanip '203.0.113.9'");

    Ok(())
}

#[laravel::test]
async fn nothing_is_banned_where_fail2ban_cannot_block(app: Application) -> laravel::Result<()> {
    answer(&fake_ssh(&app), OUTPUT);
    let server = root_server().await?;
    let user = User::factory().create().await?;

    app.post(format!("/servers/{}/ssh/bans", server.id))
        .acting_as(&user)
        .form([("address", "203.0.113.44")])
        .await
        .assert_ok()
        .assert_see("Fail2ban ne peut rien bloquer");
    assert_eq!(CommandLog::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn fail2ban_is_installed_where_apt_can_do_it(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let missing = |tools: &str| {
        let (before, _) = OUTPUT.split_once("fail2ban watching").unwrap();

        format!("{before}fail2ban missing\n{tools}done\n")
    };
    let server = deploy_server().await?;
    let user = User::factory().create().await?;
    let path = format!("/servers/{}/ssh/fail2ban", server.id);

    answer(&ssh, &missing("tool systemd\n"));
    app.post(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("ne sait pas installer fail2ban")
        .assert_see("installe le paquet");
    assert_eq!(CommandLog::query().count().await?, 0);

    ssh.forget_responses();
    answer(&ssh, &missing("tool systemd\ntool apt-get\n"));
    app.post(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Fail2ban surveille SSH.");

    let logs = CommandLog::query().order_by(CommandLog::id.asc()).get().await?;
    assert_eq!(logs.len(), 2);
    assert!(
        logs[0]
            .command
            .starts_with("# Installer fail2ban et python3-systemd et nftables\nsudo -n sh -c '")
    );
    assert!(
        logs[1]
            .command
            .starts_with("# Surveiller SSH avec fail2ban\nsudo -n sh -c '")
    );
    assert!(logs[1].command.contains("127.0.0.1/8 ::1 10.0.2.2 $ignored"));

    // Nothing is configured when apt fails.
    ssh.forget_responses();
    answer(&ssh, &missing("tool systemd\ntool apt-get\n"));
    ssh.respond_to("# Installer", CommandResult::new("E: Unable to locate package\n", 100));
    app.post(&path)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("L'installation a échoué. E: Unable to locate package");
    assert_eq!(CommandLog::query().count().await?, 3);

    Ok(())
}

/// Against a real Linux that `$SSH_TEST_KEY` opens as root and as `deploy`, on 127.0.0.1:$SSH_TEST_PORT.
/// It takes more than a minute: the server has to undo a change by itself.
#[laravel::test]
#[ignore = "needs a disposable Linux server, see SSH_TEST_PORT and SSH_TEST_KEY"]
async fn a_real_server_keeps_its_files_and_undoes_what_cuts_it_off(_app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let port: i64 = std::env::var("SSH_TEST_PORT").unwrap().parse().unwrap();
    let key_path = std::env::var("SSH_TEST_KEY").unwrap();
    let private_key = std::fs::read_to_string(&key_path)?;
    let public_key = std::fs::read_to_string(format!("{key_path}.pub"))?;
    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let connect = async |username: &str| {
        create!(Server::factory() {
            host: "127.0.0.1",
            port,
            username,
            private_key: private_key.clone(),
            public_key: public_key.trim(),
            host_key: None
        })
        .await
    };
    let root = connect("root").await?;
    let sh = async |command: &str| connector.run(&root, command, None, None).await.unwrap().output;
    let key = NewKey::parse(new_key()).unwrap();
    sh("userdel -r mallory; useradd -m -s /bin/sh mallory").await;

    for username in ["root", "deploy"] {
        let server = connect(username).await?;
        let read = async || ssh_access::read(&server).await.unwrap().unwrap();
        let reset = "rm -rf /home/mallory/.ssh /root/bait; mkdir -m 700 /home/mallory/.ssh /root/bait
            printf '# premi\\303\\250re ligne\\377\\r\\n\\nsans retour' > /home/mallory/.ssh/authorized_keys
            chmod 640 /home/mallory/.ssh/authorized_keys; chown -R mallory: /home/mallory/.ssh; cp -r /home/mallory/.ssh/authorized_keys /root/bait";
        let state = "cd /home/mallory/.ssh; stat -c '%U %a' .  authorized_keys; sha256sum < authorized_keys; ls -A /root/bait . | sort | uniq -c";
        sh(reset).await;
        let before = sh(state).await;

        // Added then removed: only the missing end of line has changed.
        let change = addition(&read().await, "mallory", &key).unwrap();
        assert_eq!(guarded_change::run(&server, &user, &change).await?, Ok(()));
        let report = read().await;
        assert_eq!(report.account("mallory").unwrap().keys().count(), 1);
        let change = removal(&server, &report, "mallory", &key.key.fingerprint).unwrap();
        assert_eq!(guarded_change::run(&server, &user, &change).await?, Ok(()));
        sh("truncate -s -1 /home/mallory/.ssh/authorized_keys").await;
        assert_eq!(sh(state).await, before);

        // The file changes, or becomes a link, after the panel has read it.
        for (trap, reason) in [
            (
                "echo '# autre' >> /home/mallory/.ssh/authorized_keys",
                "vient de changer",
            ),
            (
                "ln -sf /root/bait/authorized_keys /home/mallory/.ssh/authorized_keys",
                // Read as mallory, who may not open what the link leads to.
                "rien n'a été changé",
            ),
            (
                "rm -rf /home/mallory/.ssh; ln -s /root/bait /home/mallory/.ssh",
                "lien symbolique",
            ),
        ] {
            sh(reset).await;
            let bait = sh("sha256sum /root/bait/*; ls -lA /root/bait").await;
            let change = addition(&read().await, "mallory", &key).unwrap();
            sh(trap).await;
            let refusal = guarded_change::run(&server, &user, &change).await?.unwrap_err();
            assert!(refusal.contains(reason), "{username}, {trap}: {refusal}");
            assert_eq!(sh("sha256sum /root/bait/*; ls -lA /root/bait").await, bait, "{trap}");
        }

        assert_eq!(
            sh("ls -A /run | grep driolia; ls -A /home/mallory/.ssh /etc/ssh | grep '^\\.'").await,
            ""
        );
    }

    // Below the guards of the page: root is refused while the panel is root. The server takes it back.
    let files = "cd /etc/ssh; sha256sum sshd_config sshd_config.d/*; ls -lA sshd_config.d; sshd -T | sha256sum";
    let before = sh(files).await;
    let cut = SignInRules {
        root: RootRule::Refused,
        ..KEYS_ONLY
    };
    let change = cut.change(&ssh_access::read(&root).await?.unwrap(), None);
    let started_at = std::time::Instant::now();
    let reason = guarded_change::run(&root, &user, &change).await?.unwrap_err();
    assert!(reason.contains("l'annule tout seul"), "{reason}");
    assert!(
        connector.run(&root, "true", None, None).await.is_err(),
        "root is really refused"
    );
    tokio::time::sleep(std::time::Duration::from_secs(66).saturating_sub(started_at.elapsed())).await;
    assert_eq!(sh(files).await, before);
    sh("userdel -r mallory; rm -rf /root/bait").await;

    Ok(())
}

/// See the test above. It installs fail2ban when the server does not have it.
#[laravel::test]
#[ignore = "needs a disposable Debian server, see SSH_TEST_PORT and SSH_TEST_KEY"]
async fn a_real_server_lifts_a_ban_that_cuts_the_panel(_app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let key_path = std::env::var("SSH_TEST_KEY").unwrap();
    let server = create!(Server::factory().without_root() {
        host: "127.0.0.1",
        port: std::env::var("SSH_TEST_PORT").unwrap().parse::<i64>().unwrap(),
        private_key: std::fs::read_to_string(&key_path)?,
        public_key: std::fs::read_to_string(format!("{key_path}.pub"))?.trim(),
        host_key: None
    })
    .await?;
    let read = async || ssh_access::read(&server).await.unwrap().unwrap();
    let report = read().await;

    if report.fail2ban.state != Fail2banState::Watching || report.fail2ban.missing_tool.is_some() {
        assert_eq!(fail2ban::set_up(&server, &user, &report).await?, Ok(()));
    }

    let bans =
        |report: ssh_access::report::Report| report.fail2ban.bans.iter().map(|ban| ban.address).collect::<Vec<_>>();
    let before = bans(read().await);

    // Below the guard of the page, which refuses this address.
    let started_at = std::time::Instant::now();
    let reason = fail2ban::ban(&server, &user, report.panel_address.unwrap())
        .await?
        .unwrap_err();
    assert!(reason.contains("l'annule tout seul"), "{reason}");
    tokio::time::sleep(std::time::Duration::from_secs(68).saturating_sub(started_at.elapsed())).await;

    let report = read().await;
    assert_eq!(report.fail2ban.state, Fail2banState::Watching);
    assert_eq!(bans(report), before);

    Ok(())
}
