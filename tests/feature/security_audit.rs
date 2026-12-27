//! The security check of a server: what it reads, what it makes of it, and what the pages show.
//!
//! The outputs come from a real Debian 13, read as root, then without privileges, then with ufw.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use laravel::model::{create, update};
use laravel::testing::prelude::*;
use laravel::time::ToSpan;
use tokio::sync::mpsc::UnboundedSender;

use app::models::{
    CommandLog, Connection, Permission, Reach, Role, SecurityCheck, SecurityException, SecurityFacts, Server,
    ServerGroup, ServerStatus, Severity, User,
};
use app::services::security_audit::verdict::Verdict;
use app::services::security_audit::{self, facts};
use app::services::ssh::{CommandResult, ServerConnectionError, ServerConnector};
use app::testing::{FakeServerConnector, fake_ssh};

const DEFAULT: &str = include_str!("../fixtures/security-default.txt");
const UNPRIVILEGED: &str = include_str!("../fixtures/security-unprivileged.txt");
const UFW: &str = include_str!("../fixtures/security-ufw.txt");

/// In the script of the check only.
const AUDIT: &str = "@@%s";

fn read(output: &str) -> SecurityFacts {
    facts::read(output, None, laravel::now().timestamp().as_second()).expect("the output is readable")
}

/// Puts lines at the end of a section.
fn with(output: &str, section: &str, lines: &str) -> String {
    let title = format!("@@{section}\n");
    assert!(output.contains(&title), "no section {section}");

    output.replace(&title, &format!("{title}{lines}\n"))
}

async fn judge(output: &str) -> laravel::Result<Verdict> {
    let server = Server::factory().create().await?;

    Ok(Verdict::of(&server, &read(output), laravel::now().timestamp(), &[]))
}

fn points(verdict: &Verdict) -> Vec<(&str, Severity)> {
    verdict
        .findings
        .iter()
        .map(|finding| (finding.point.as_str(), finding.severity))
        .collect()
}

/// The panel of a server, checked once with this output.
async fn check(app: &Application, server: &Server, user: &User, output: &str) -> String {
    let ssh = fake_ssh(app);
    ssh.respond_to(AUDIT, CommandResult::new(output, 0));

    let response = app
        .post(format!("/servers/{}/security", server.id))
        .acting_as(user)
        .await;

    response.assert_ok();
    response.text()
}

#[laravel::test]
async fn a_default_debian_has_a_few_points_to_fix(_app: Application) -> laravel::Result<()> {
    let facts = read(DEFAULT);
    assert!(facts.as_root);
    assert_eq!(facts.open_accounts, Some(vec![]));
    assert_eq!(facts.other_roots, Some(vec![]));
    assert_eq!(facts.free_sudoers, Some(vec!["deploy".to_owned()]));
    assert_eq!(facts.services, Some(vec![]), "nginx and SSH are meant to be reached");
    assert!(!facts.firewall.as_ref().expect("the rules were read").filters);

    let verdict = judge(DEFAULT).await?;

    assert_eq!(
        points(&verdict),
        [
            ("firewall", Severity::Warning),
            ("ssh_passwords", Severity::Info),
            ("security_updates", Severity::Info),
            ("sudo", Severity::Info),
        ]
    );
    assert_eq!((verdict.mark.score, verdict.mark.letter), (81, 'B'));
    assert!(verdict.unverified.is_empty());

    let areas: Vec<_> = verdict
        .areas
        .iter()
        .map(|area| (area.label, area.mark.letter))
        .collect();
    assert_eq!(
        areas,
        [
            ("Accès SSH", 'A'),
            ("Réseau", 'B'),
            ("Mises à jour", 'A'),
            ("Comptes", 'A')
        ]
    );

    Ok(())
}

#[laravel::test]
async fn a_server_with_keys_only_a_firewall_and_its_updates_gets_an_a(_app: Application) -> laravel::Result<()> {
    // The machine of the ufw fixture, once its services are closed, its updates done and its passwords off.
    let clean = UFW
        .replace("passwordauthentication yes", "passwordauthentication no")
        .lines()
        .filter(|line| !line.starts_with("Inst ") && !line.contains("(\"nc"))
        .collect::<Vec<_>>()
        .join("\n");
    let verdict = judge(&clean).await?;

    assert_eq!(points(&verdict), [("sudo", Severity::Info)]);
    assert_eq!((verdict.mark.score, verdict.mark.letter), (97, 'A'));

    Ok(())
}

#[laravel::test]
async fn what_the_firewall_lets_through_is_told_from_what_it_blocks(_app: Application) -> laravel::Result<()> {
    let services = read(UFW).services.expect("the ports were read");
    let reach = |port| {
        services
            .iter()
            .find(|service| service.port == port)
            .map(|service| service.reach)
    };

    assert_eq!(reach(5432), Some(Reach::Open));
    assert_eq!(reach(27017), Some(Reach::Open), "opened by a range");
    assert_eq!(reach(3306), Some(Reach::Blocked), "nobody opened it");
    assert_eq!(reach(9200), Some(Reach::Blocked), "denied by a rule");
    assert_eq!(reach(6379), Some(Reach::Blocked), "open to one address only");

    let verdict = judge(UFW).await?;

    assert!(verdict.mark.score <= 59);
    assert!(
        "DE".contains(verdict.mark.letter),
        "a database open to the world is never a B"
    );
    assert_eq!(verdict.count(Severity::Critical), 2);

    Ok(())
}

#[laravel::test]
async fn what_could_not_be_read_never_counts_as_good(_app: Application) -> laravel::Result<()> {
    let facts = read(UNPRIVILEGED);
    assert!(!facts.as_root);
    assert_eq!((facts.ssh, facts.open_accounts, facts.firewall), (None, None, None));

    let verdict = judge(UNPRIVILEGED).await?;
    let passed: Vec<_> = verdict.passed.iter().map(|note| note.title.as_str()).collect();

    assert!(verdict.unverified.len() >= 6, "{:?}", verdict.unverified);
    assert!(
        verdict
            .unverified
            .iter()
            .all(|note| !passed.contains(&note.title.as_str()))
    );
    assert_ne!(verdict.mark.letter, 'A');
    assert!(
        verdict
            .areas
            .iter()
            .all(|area| area.unverified == 0 || area.mark.letter != 'A')
    );

    Ok(())
}

#[laravel::test]
async fn each_weak_point_comes_with_its_severity(_app: Application) -> laravel::Result<()> {
    let cases = [
        (with(DEFAULT, "roots", " toor"), "other_roots", Severity::Critical),
        (
            with(DEFAULT, "passwords", " empty|invite"),
            "open_accounts",
            Severity::Critical,
        ),
        (
            with(DEFAULT, "passwords", " set|alice"),
            "ssh_passwords",
            Severity::Warning,
        ),
        (
            DEFAULT.replace("640|root|shadow|/etc/shadow\n", "644|root|shadow|/etc/shadow\n"),
            "files",
            Severity::Critical,
        ),
        (
            with(DEFAULT, "weak_keys", " RSA|1024|alice|vieux portable"),
            "weak_keys",
            Severity::Warning,
        ),
        (
            with(
                DEFAULT,
                "ports",
                " tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:((\"redis-server\",pid=9,fd=6))",
            ),
            "service:6379",
            Severity::Critical,
        ),
    ];

    for (output, point, severity) in cases {
        assert_ne!(output, DEFAULT, "{point} changed nothing");

        let verdict = judge(&output).await?;

        assert!(
            points(&verdict).contains(&(point, severity)),
            "{point}: {:?}",
            points(&verdict)
        );
        assert_eq!(verdict.mark.score <= 59, severity == Severity::Critical, "{point}");
    }

    let local = with(
        DEFAULT,
        "ports",
        " tcp LISTEN 0 511 127.0.0.1:6379 0.0.0.0:* users:((\"redis-server\",pid=9,fd=6))",
    );
    assert_eq!(judge(&local).await?.count(Severity::Critical), 0);

    Ok(())
}

#[laravel::test]
async fn an_update_that_waits_gets_more_serious(_app: Application) -> laravel::Result<()> {
    let now = laravel::now().timestamp().as_second();
    let server = Server::factory().create().await?;
    let first = facts::read(DEFAULT, None, now - 40 * 86_400).expect("readable");
    let facts = facts::read(DEFAULT, Some(&first), now).expect("readable");
    let verdict = Verdict::of(&server, &facts, laravel::now().timestamp(), &[]);

    assert!(points(&verdict).contains(&("security_updates", Severity::Critical)));

    Ok(())
}

#[laravel::test]
async fn ports_that_nobody_understands_are_not_said_to_be_closed(_app: Application) -> laravel::Result<()> {
    let (before, rest) = DEFAULT.split_once("@@ports\n").expect("a section");
    let (_, after) = rest.split_once("@@").expect("another one");

    for listing in ["", " LISTEN 0 511 0.0.0.0:6379 0.0.0.0:*\n"] {
        assert_eq!(read(&format!("{before}@@ports\n{listing}\n@@{after}")).services, None);
    }

    Ok(())
}

#[laravel::test]
async fn an_output_that_was_cut_is_not_a_result(_app: Application) -> laravel::Result<()> {
    let now = laravel::now().timestamp().as_second();
    let cut = DEFAULT.split("@@ports").next().unwrap();

    for output in ["", "Permission denied", cut] {
        assert_eq!(facts::read(output, None, now), None);
    }

    Ok(())
}

#[laravel::test]
async fn the_panel_shows_the_last_result_without_reaching_the_server(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let ssh = fake_ssh(&app);
    let url = format!("/servers/{}/security", server.id);

    let never = app.get(&url).acting_as(&user).await;
    never
        .assert_ok()
        .assert_see("jamais été contrôlé")
        .assert_see("Contrôler maintenant");
    ssh.assert_nothing_ran();

    let checked = check(&app, &server, &user, DEFAULT).await;
    assert!(checked.contains("81 sur 100, 4 points à corriger"), "{checked}");

    let ssh = fake_ssh(&app);
    app.get(&url)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("81 sur 100");
    ssh.assert_nothing_ran();

    Ok(())
}

#[laravel::test]
async fn a_check_leaves_no_trace_in_the_history_and_keeps_no_secret(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().without_root().create().await?;
    let ssh = fake_ssh(&app);
    ssh.respond_to(AUDIT, CommandResult::new(with(DEFAULT, "passwords", " set|alice"), 0));

    app.post(format!("/servers/{}/security", server.id))
        .acting_as(&user)
        .await
        .assert_ok();

    assert_eq!(ssh.commands().len(), 1, "a single round trip");
    assert_eq!(CommandLog::query().count().await?, 0);

    let check = SecurityCheck::query().sole().await?;
    let stored = serde_json::to_string(&check.facts)?;
    assert!(stored.contains("alice"));
    assert!(!stored.contains("$y$") && !stored.contains("$6$"));

    Ok(())
}

#[laravel::test]
async fn a_check_that_fails_keeps_the_last_result_and_says_so(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    check(&app, &server, &user, DEFAULT).await;

    let ssh = fake_ssh(&app);
    ssh.fail_on(AUDIT, ServerConnectionError::Failed("Connexion refusée.".to_owned()));
    let page = app
        .post(format!("/servers/{}/security", server.id))
        .acting_as(&user)
        .await;

    page.assert_ok()
        .assert_see("Le dernier contrôle a échoué")
        .assert_see("81 sur 100");

    let garbled = check(&app, &server, &user, "bash: base64: command not found").await;
    assert!(garbled.contains("pas donné de résultat lisible") && garbled.contains("81 sur 100"));

    Ok(())
}

#[laravel::test]
async fn what_a_server_says_is_never_trusted(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let hostile = with(
        &with(
            &with(DEFAULT, "weak_keys", " RSA|1024|alice|<script>alert(1)</script>"),
            "passwords",
            " empty|x;reboot\n empty|<img src=x>",
        ),
        "files",
        " 666|root|root|/etc/x;reboot",
    );
    let page = check(&app, &server, &user, &hostile).await;

    assert!(!page.contains("<script>alert") && !page.contains("<img src=x"));
    assert!(
        !page.contains("passwd -l x;reboot"),
        "it would be copied into a terminal"
    );
    assert!(!page.contains("chmod 600 /etc/x;reboot"));

    // A flood is bounded.
    let flood = (0..5000)
        .map(|n| format!(" empty|compte{n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let page = check(&app, &server, &user, &with(DEFAULT, "passwords", &flood)).await;
    assert!(page.len() < 200_000, "{} bytes", page.len());

    Ok(())
}

fn acceptance(check: &SecurityCheck, point: &str, reason: &str) -> Vec<(&'static str, String)> {
    vec![
        ("point", point.to_owned()),
        ("checked_at", check.checked_at.expect("checked").as_second().to_string()),
        ("reason", reason.to_owned()),
    ]
}

#[laravel::test]
async fn an_accepted_risk_no_longer_lowers_the_mark_until_put_back(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { name: "Alice Martin" }).await?;
    let server = Server::factory().create().await?;
    check(&app, &server, &user, DEFAULT).await;
    let last = SecurityCheck::query().sole().await?;
    let url = format!("/servers/{}/security/exceptions", server.id);

    app.post(&url)
        .acting_as(&user)
        .form(acceptance(&last, "firewall", "Celui de mon hébergeur suffit"))
        .await
        .assert_ok()
        .assert_see("91 sur 100, 3 points à corriger")
        .assert_see("Celui de mon hébergeur suffit")
        .assert_see("Alice Martin");

    let exception = SecurityException::query().sole().await?;
    assert_eq!(
        (exception.point.as_str(), exception.user_id),
        ("firewall", Some(user.id))
    );

    app.delete(format!("{url}?exception={}", exception.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("81 sur 100, 4 points à corriger");
    assert_eq!(SecurityException::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn a_risk_is_only_accepted_with_a_reason_and_as_it_was_shown(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    check(&app, &server, &user, DEFAULT).await;
    let last = SecurityCheck::query().sole().await?;
    let url = format!("/servers/{}/security/exceptions", server.id);
    let mut stale = acceptance(&last, "firewall", "Connu");
    stale[1].1 = "1".to_owned();

    for (form, message) in [
        (acceptance(&last, "firewall", "  "), "Donne une raison"),
        (acceptance(&last, "firewall", &"a".repeat(501)), "500 caractères"),
        (stale, "Un nouveau contrôle a eu lieu"),
        (
            acceptance(&last, "other_roots", "Connu"),
            "Un nouveau contrôle a eu lieu",
        ),
        (
            acceptance(&last, "' OR 1=1 --", "Connu"),
            "Un nouveau contrôle a eu lieu",
        ),
    ] {
        app.post(&url)
            .acting_as(&user)
            .form(&form)
            .await
            .assert_ok()
            .assert_see(message)
            .assert_see("81 sur 100");
    }

    assert_eq!(SecurityException::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn an_accepted_risk_comes_back_when_it_changes(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let one = with(DEFAULT, "passwords", " set|alice");
    let two = with(DEFAULT, "passwords", " set|alice\n set|bob");
    check(&app, &server, &user, &one).await;
    let last = SecurityCheck::query().sole().await?;

    app.post(format!("/servers/{}/security/exceptions", server.id))
        .acting_as(&user)
        .form(acceptance(&last, "ssh_passwords", "Alice n'a pas de clé"))
        .await
        .assert_ok();

    let score = |page: &str| {
        page.split(" sur 100")
            .next()
            .unwrap()
            .rsplit('>')
            .next()
            .unwrap()
            .trim()
            .to_owned()
    };
    let accepted = check(&app, &server, &user, &one).await;
    let changed = check(&app, &server, &user, &two).await;
    let gone = check(&app, &server, &user, DEFAULT).await;

    assert!(!accepted.contains("mais il a changé depuis"));
    assert!(changed.contains("mais il a changé depuis"), "bob was not accepted");
    assert_ne!(score(&accepted), score(&changed));
    // Less serious than what was accepted: still covered.
    assert!(!gone.contains("mais il a changé depuis"));

    Ok(())
}

#[laravel::test]
async fn an_exception_is_only_removed_through_its_own_server(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let (server, other) = (Server::factory().create().await?, Server::factory().create().await?);
    let exception = create!(SecurityException {
        server_id: server.id,
        point: "firewall",
        title: "Aucun pare-feu",
        severity: Severity::Warning,
        reason: "Connu",
    })
    .await?;

    app.delete(format!(
        "/servers/{}/security/exceptions?exception={}",
        other.id, exception.id
    ))
    .acting_as(&user)
    .await
    .assert_ok();

    assert_eq!(SecurityException::query().count().await?, 1);

    Ok(())
}

async fn account(permissions: &[Permission]) -> laravel::Result<User> {
    let role = Role::factory().allowing(permissions).create().await?;

    User::factory().with_role(&role).create().await
}

#[laravel::test]
async fn a_reader_checks_but_accepts_nothing(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let reader = account(&[Permission::ReadSecurity]).await?;
    let stranger = account(&[Permission::ReadLogs]).await?;
    let page = check(&app, &server, &reader, DEFAULT).await;
    let last = SecurityCheck::query().sole().await?;
    let url = format!("/servers/{}/security", server.id);

    assert!(page.contains("Contrôler maintenant") && !page.contains("Accepter ce risque"));
    app.post(format!("{url}/exceptions"))
        .acting_as(&reader)
        .form(acceptance(&last, "firewall", "Connu"))
        .await
        .assert_forbidden();
    app.delete(format!("{url}/exceptions?exception=1"))
        .acting_as(&reader)
        .await
        .assert_forbidden();

    app.get(&url).acting_as(&stranger).await.assert_forbidden();
    app.post(&url).acting_as(&stranger).await.assert_forbidden();
    app.get("/security").acting_as(&stranger).await.assert_forbidden();
    app.post("/security").acting_as(&stranger).await.assert_forbidden();

    Ok(())
}

#[laravel::test]
async fn a_server_that_takes_no_command_is_not_checked(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = create!(Server::factory() { connection: Connection::MetricsAgent }).await?;
    let ssh = fake_ssh(&app);

    app.post(format!("/servers/{}/security", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("pas de commandes");
    ssh.assert_nothing_ran();

    Ok(())
}

async fn due() -> laravel::Result<Vec<String>> {
    Ok(security_audit::due()
        .await?
        .into_iter()
        .map(|server| server.name)
        .collect())
}

#[laravel::test]
async fn each_server_is_checked_once_a_day_when_it_can_be(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to(AUDIT, CommandResult::new(DEFAULT, 0));
    create!(Server::factory() { name: "web" }).await?;
    create!(Server::factory() { name: "metriques", connection: Connection::MetricsAgent }).await?;
    create!(Server::factory() { name: "eteint", status: ServerStatus::Offline }).await?;
    create!(Server::factory().pending() { name: "attente" }).await?;

    assert_eq!(due().await?, ["web"]);
    app.command("security:check")
        .await
        .assert_successful()
        .assert_output_contains("web : contrôlé");
    assert_eq!(ssh.commands().len(), 1);
    assert_eq!(due().await?, Vec::<String>::new());

    app.travel(23.hours());
    assert_eq!(due().await?, Vec::<String>::new());
    app.travel(2.hours());
    assert_eq!(due().await?, ["web"]);

    Ok(())
}

#[laravel::test]
async fn a_failed_check_waits_an_hour(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.fail_on(AUDIT, ServerConnectionError::Failed("Connexion refusée.".to_owned()));
    create!(Server::factory() { name: "web" }).await?;

    app.command("security:check").await.assert_successful();
    app.travel(50.minutes());
    assert_eq!(due().await?, Vec::<String>::new());
    app.travel(20.minutes());
    assert_eq!(due().await?, ["web"]);

    Ok(())
}

#[laravel::test]
async fn many_servers_are_spread_over_several_turns(_app: Application) -> laravel::Result<()> {
    Server::factory().count(25).create().await?;

    assert_eq!(due().await?.len(), 10);

    Ok(())
}

#[derive(Default)]
struct CursedConnector;

#[async_trait]
impl ServerConnector for CursedConnector {
    async fn run(
        &self,
        server: &Server,
        _command: &str,
        _output: Option<UnboundedSender<String>>,
        _timeout: Option<Duration>,
    ) -> Result<CommandResult, ServerConnectionError> {
        assert_ne!(server.name, "Maudit", "this server breaks everything");

        Ok(CommandResult::new(DEFAULT, 0))
    }
}

#[laravel::test]
async fn a_broken_server_does_not_stop_the_others(app: Application) -> laravel::Result<()> {
    app.swap_as(Arc::new(CursedConnector) as Arc<dyn ServerConnector>);
    create!(Server::factory() { name: "Maudit" }).await?;
    Server::factory().count(4).create().await?;

    app.command("security:check").await.assert_successful();

    let checked = SecurityCheck::query()
        .filter(SecurityCheck::checked_at.is_not_null())
        .count()
        .await?;
    assert_eq!(checked, 4);

    Ok(())
}

/// The names in the order of the page.
fn order<'a>(page: &str, names: &[&'a str]) -> Vec<&'a str> {
    let mut found: Vec<_> = names
        .iter()
        .filter_map(|name| page.find(&format!("font-medium\">{name}<")).map(|at| (at, *name)))
        .collect();
    found.sort_unstable();

    found.into_iter().map(|(_, name)| name).collect()
}

#[laravel::test]
async fn the_page_of_all_servers_starts_with_the_worst(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let group = create!(ServerGroup::factory() { name: "Production" }).await?;
    create!(Server::factory() { name: "neuf" }).await?;
    let good = create!(Server::factory() { name: "bon", server_group_id: group.id }).await?;
    let bad = create!(Server::factory() { name: "mauvais" }).await?;
    let old = create!(Server::factory() { name: "ancien" }).await?;
    create!(Server::factory() { name: "metriques", connection: Connection::MetricsAgent }).await?;
    check(&app, &good, &user, DEFAULT).await;
    check(&app, &bad, &user, UFW).await;
    check(&app, &old, &user, UNPRIVILEGED).await;
    let mut last = SecurityCheck::first_where(SecurityCheck::server_id.eq(old.id))
        .await?
        .expect("checked");
    update!(last {
        checked_at: laravel::now().timestamp() - 200.hours()
    })
    .await?;

    let ssh = fake_ssh(&app);
    let page = app.get("/security").acting_as(&user).await;
    page.assert_ok()
        .assert_see("2&nbsp;points critiques sur 1&nbsp;serveur")
        .assert_see("a jamais été contrôlé")
        .assert_see("1&nbsp;résultat date de plus de trois jours")
        .assert_see("Tout contrôler");
    ssh.assert_nothing_ran();
    assert_eq!(
        order(&page.text(), &["neuf", "bon", "mauvais", "ancien", "metriques"]),
        ["mauvais", "ancien", "bon", "neuf", "metriques"]
    );

    let filtered = app
        .get(format!("/security?scope=group:{}", group.id))
        .acting_as(&user)
        .await
        .text();
    assert_eq!(order(&filtered, &["neuf", "bon", "mauvais"]), ["bon"]);

    Ok(())
}

#[laravel::test]
async fn everything_is_checked_in_the_scope_of_the_role(app: Application) -> laravel::Result<()> {
    let ssh: Arc<FakeServerConnector> = fake_ssh(&app);
    ssh.respond_to(AUDIT, CommandResult::new(DEFAULT, 0));
    let group = ServerGroup::factory().create().await?;
    let own = create!(Server::factory() { name: "le-mien", server_group_id: group.id }).await?;
    create!(Server::factory() { name: "interdit" }).await?;
    let role = Role::factory()
        .allowing(&[Permission::ReadSecurity])
        .limited()
        .create()
        .await?;
    role.server_groups().attach(&group).await?;
    let user = User::factory().with_role(&role).create().await?;

    app.post("/security").acting_as(&user).await.assert_redirect_to("/");

    for _ in 0..100 {
        if SecurityCheck::query()
            .filter(SecurityCheck::checked_at.is_not_null())
            .exists()
            .await?
        {
            break;
        }

        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let checks = SecurityCheck::query().get().await?;
    assert_eq!(checks.iter().map(|check| check.server_id).collect::<Vec<_>>(), [own.id]);
    assert!(checks[0].checked_at.is_some());

    let page = app.get("/security").acting_as(&user).await;
    page.assert_ok().assert_see("le-mien").assert_dont_see("interdit");

    Ok(())
}
