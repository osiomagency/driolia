use laravel::auth::TwoFactorCredentials;
use laravel::auth::social::{self, Provider};
use laravel::http::client::{self, HttpFake};
use laravel::model::create;
use laravel::testing::TestRequest;
use laravel::testing::prelude::*;

use app::models::{AccessEvent, AccessEventKind, AccessRules, NotificationChannel, Severity, SignInLevel, User};
use app::services::access_log::{self, FROM_EVERYWHERE};
use app::support::visit::Visit;

const EDGE: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0";

fn app_with_github() -> Application {
    app::testing::configure()
        .with_envs([("GITHUB_CLIENT_ID", "id"), ("GITHUB_CLIENT_SECRET", "secret")])
        .create()
}

/// The warnings sent once there are this many, which happens after the answer.
pub async fn sent(http: &HttpFake, count: usize) -> Vec<String> {
    for _ in 0..100 {
        if http.sent().len() >= count {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    // One too many would come just after.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    http.sent().iter().map(|request| request.data().to_string()).collect()
}

fn sign_in(app: &Application, email: &str, password: &str) -> TestRequest {
    app.post("/login")
        .header("User-Agent", EDGE)
        .form([("email", email), ("password", password)])
}

fn visit(ip: [u8; 4]) -> Visit {
    Visit {
        ip: ip.into(),
        network: std::net::IpAddr::from(ip).to_string(),
        user_agent: Some(EDGE.to_owned()),
    }
}

async fn refusals() -> laravel::Result<Vec<AccessEvent>> {
    AccessEvent::query()
        .filter(AccessEvent::kind.eq(AccessEventKind::Refused))
        .order_by(AccessEvent::id)
        .get()
        .await
}

#[laravel::test]
async fn it_tells_who_came_how_and_from_where(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { name: "Noa", email: "noa@example.com" }).await?;

    sign_in(&app, "noa@example.com", "mauvais")
        .with_ip([203, 0, 113, 7])
        .await;
    let session = sign_in(&app, "Noa@Example.com ", "password").await;
    app.post("/logout").with_cookies_from(&session).await;

    let kinds: Vec<_> = AccessEvent::query()
        .order_by(AccessEvent::id)
        .get()
        .await?
        .into_iter()
        .map(|event| (event.kind, event.user_id, event.detail))
        .collect();
    assert_eq!(
        kinds,
        [
            (
                AccessEventKind::Refused,
                Some(user.id),
                Some("Mot de passe refusé".to_owned())
            ),
            (
                AccessEventKind::SignedIn,
                Some(user.id),
                Some("Mot de passe".to_owned())
            ),
            (AccessEventKind::SignedOut, Some(user.id), None),
        ]
    );

    app.get("/access-log")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&["Déconnexion", "Connexion", "Refus"])
        .assert_see("203.0.113.7")
        .assert_see("Edge sur Windows")
        .assert_dont_see("mauvais");

    Ok(())
}

#[laravel::test]
async fn a_second_step_is_one_line_that_tells_both(app: Application) -> laravel::Result<()> {
    let credentials = TwoFactorCredentials::generate()?;
    create!(User::factory() { email: "noa@example.com", two_factor: &credentials }).await?;

    let login = sign_in(&app, "noa@example.com", "password").await;
    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .form([("code", "abcdef")])
        .await;
    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .form([("code", credentials.current_code())])
        .await
        .assert_redirect_to("/");

    let events = AccessEvent::query().order_by(AccessEvent::id).get().await?;
    let details: Vec<_> = events.iter().map(|event| event.detail.as_deref().unwrap()).collect();
    assert_eq!(details, ["Code refusé", "Mot de passe et code"]);

    Ok(())
}

#[laravel::test(app = app_with_github)]
async fn sso_is_logged_too_refusals_included(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;

    for email in ["noa@example.com", "inconnu@example.com"] {
        let _social = social::fake().with(Provider::GITHUB, social::User::fake(email).verified_email(email));
        app.get("/auth/github/callback").await;
    }

    let events = AccessEvent::query().order_by(AccessEvent::id).get().await?;
    let lines: Vec<_> = events
        .iter()
        .map(|event| (event.kind, event.email.as_deref().unwrap()))
        .collect();
    assert_eq!(
        lines,
        [
            (AccessEventKind::SignedIn, "noa@example.com"),
            (AccessEventKind::Refused, "inconnu@example.com"),
        ]
    );
    assert_eq!(events[0].detail.as_deref(), Some("GitHub"));

    Ok(())
}

#[laravel::test]
async fn an_attack_from_one_address_is_one_line(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { email: "noa@example.com" }).await?;

    for _ in 0..200 {
        sign_in(&app, "noa@example.com", "mauvais")
            .with_ip([203, 0, 113, 7])
            .await
            .assert_guest();
    }

    let [line] = &refusals().await?[..] else {
        panic!("one line")
    };
    assert_eq!(
        (line.attempts, line.detail.as_deref()),
        (200, Some("Trop de tentatives"))
    );

    app.get("/access-log").acting_as(&user).await.assert_see("200 fois");

    Ok(())
}

#[laravel::test]
async fn trying_many_addresses_does_not_fill_the_log(app: Application) -> laravel::Result<()> {
    for number in 0..60 {
        access_log::write_refusal(
            Some(&format!("cible{number}@example.com")),
            "Mot de passe refusé",
            &visit([203, 0, 113, 7]),
        )
        .await?;
    }

    let lines = refusals().await?;
    assert_eq!(lines.len(), 6);
    assert_eq!((lines[5].email.as_deref(), lines[5].attempts), (None, 55));

    // From everywhere at once.
    for number in 0..400_u32 {
        let [_, _, high, low] = number.to_be_bytes();
        access_log::write_refusal(
            Some("noa@example.com"),
            "Mot de passe refusé",
            &visit([198, 18, high, low]),
        )
        .await?;
    }

    let lines = refusals().await?;
    assert_eq!(lines.len(), 301);
    let last = lines.last().unwrap();
    assert_eq!(
        (last.detail.as_deref(), last.ip.as_deref()),
        (Some(FROM_EVERYWHERE), None)
    );
    assert_eq!(lines.iter().map(|line| line.attempts).sum::<i64>(), 460);

    app.travel(61.minutes());
    access_log::write_refusal(Some("noa@example.com"), "Mot de passe refusé", &visit([198, 18, 0, 1])).await?;
    assert_eq!(refusals().await?.len(), 302);

    Ok(())
}

#[laravel::test]
async fn a_password_typed_as_an_address_is_not_kept(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    for text in ["Tr0ub4dor&3@maison", "correct horse battery staple", "secret@!.fr"] {
        access_log::write_refusal(Some(text), "Mot de passe refusé", &visit([203, 0, 113, 7])).await?;
    }
    sign_in(&app, "Tr0ub4dor&3@maison", "x").await;

    assert!(refusals().await?.iter().all(|line| line.email.is_none()));
    app.get("/access-log")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see("Tr0ub4dor")
        .assert_dont_see("battery");

    Ok(())
}

#[laravel::test]
async fn what_a_visitor_chose_is_only_text(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let hostile = "<script>alert(1)</script>";

    for agent in [hostile, "Edg/<img src=x onerror=alert(1)>", &"A".repeat(20_000)] {
        app.post("/login")
            .header("User-Agent", agent)
            .form([("email", "\"><svg/onload=alert(1)>@example.com"), ("password", hostile)])
            .await;
        app.travel(61.minutes());
    }

    for line in refusals().await? {
        assert_eq!(line.email, None);
        assert!(line.user_agent.unwrap_or_default().chars().count() <= 512);
    }
    app.get("/access-log")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see_html("alert(1)")
        .assert_dont_see_html("<svg/onload")
        .assert_dont_see_html(&"A".repeat(100));

    Ok(())
}

#[laravel::test]
async fn it_is_filtered_by_kind_and_account_and_split_in_pages(app: Application) -> laravel::Result<()> {
    let noa = create!(User::factory() { name: "Noa", email: "noa@example.com" }).await?;
    let lea = create!(User::factory() { name: "Léa", email: "lea@example.com" }).await?;
    access_log::write(
        &noa,
        AccessEventKind::SignedIn,
        Some("ligne-connexion"),
        &visit([203, 0, 113, 1]),
    )
    .await?;
    access_log::write(
        &lea,
        AccessEventKind::PasswordChanged,
        Some("ligne-changement"),
        &visit([203, 0, 113, 2]),
    )
    .await?;
    access_log::write_refusal(Some("lea@example.com"), "ligne-refus", &visit([203, 0, 113, 3])).await?;

    let page = |query: &str| app.get(format!("/access-log{query}")).acting_as(&noa);
    let expect = async |query: &str, seen: &[&str]| {
        let response = page(query).await;
        response.assert_ok();
        for line in ["ligne-connexion", "ligne-changement", "ligne-refus"] {
            if seen.contains(&line) {
                response.assert_see(line);
            } else {
                response.assert_dont_see(line);
            }
        }
    };

    expect("", &["ligne-connexion", "ligne-changement", "ligne-refus"]).await;
    expect("?kind=sign_ins", &["ligne-connexion"]).await;
    expect("?kind=refusals", &["ligne-refus"]).await;
    expect("?kind=changes", &["ligne-changement"]).await;
    expect(&format!("?account={}", lea.id), &["ligne-changement", "ligne-refus"]).await;
    expect(&format!("?kind=refusals&account={}", noa.id), &[]).await;
    page("?kind=refusals&account=999999999")
        .await
        .assert_see("Rien ne correspond à ces filtres.");
    page("?kind=%3Cscript%3E&account=x")
        .await
        .assert_ok()
        .assert_dont_see_html("<script>\"");

    for _ in 0..50 {
        access_log::write(&noa, AccessEventKind::SignedIn, None, &visit([203, 0, 113, 1])).await?;
    }
    page("").await.assert_dont_see("ligne-connexion");
    page("?page=2").await.assert_see("ligne-connexion");

    Ok(())
}

#[laravel::test]
async fn only_those_who_manage_accounts_read_it(app: Application) -> laravel::Result<()> {
    let viewer = User::factory().viewer().create().await?;

    app.get("/access-log").acting_as(&viewer).await.assert_forbidden();
    app.get("/access-log").await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn lines_are_forgotten_after_a_year(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    access_log::write(&user, AccessEventKind::SignedIn, None, &visit([203, 0, 113, 1])).await?;
    app.travel(364.days());
    app.command("access:prune").await.assert_successful();
    assert_eq!(AccessEvent::query().count().await?, 1);

    access_log::write(&user, AccessEventKind::SignedIn, None, &visit([203, 0, 113, 1])).await?;
    app.travel(2.days());
    app.command("access:prune").await.assert_successful();
    assert_eq!(AccessEvent::query().count().await?, 1);

    Ok(())
}

#[laravel::test]
async fn a_device_never_seen_is_announced_once(app: Application) -> laravel::Result<()> {
    let http = client::fake();
    create!(NotificationChannel::factory() { minimum_severity: Severity::Warning }).await?;
    create!(User::factory() { name: "Noa", email: "noa@example.com" }).await?;

    let first = sign_in(&app, "noa@example.com", "password")
        .with_ip([203, 0, 113, 7])
        .await;
    let [alert] = &sent(&http, 1).await[..] else {
        panic!("one warning")
    };
    assert!(alert.contains("Nouvel appareil sur le compte de Noa"), "{alert}");
    assert!(
        alert.contains("Edge sur Windows") && alert.contains("203.0.113.7"),
        "{alert}"
    );

    // The same browser again: signing out does not make it a stranger.
    app.post("/logout").with_cookies_from(&first).await;
    sign_in(&app, "noa@example.com", "password")
        .with_cookies_from(&first)
        .await
        .assert_redirect_to("/");
    assert_eq!(sent(&http, 2).await.len(), 1);

    // A made up token is no known device.
    sign_in(&app, "noa@example.com", "password")
        .cookie("driolia_device", "a".repeat(40))
        .await;
    assert_eq!(sent(&http, 2).await.len(), 2);

    Ok(())
}

#[laravel::test]
async fn new_devices_are_not_announced_when_the_rule_is_off(app: Application) -> laravel::Result<()> {
    let http = client::fake();
    NotificationChannel::factory().create().await?;
    create!(User::factory() { email: "noa@example.com" }).await?;
    create!(AccessRules {
        sign_in: SignInLevel::Password,
        idle_minutes: 720,
        warns_of_new_devices: false,
    })
    .await?;

    sign_in(&app, "noa@example.com", "password")
        .await
        .assert_redirect_to("/");
    assert!(sent(&http, 0).await.is_empty());

    Ok(())
}

#[laravel::test]
async fn an_attack_is_announced_once_an_hour(_app: Application) -> laravel::Result<()> {
    let http = client::fake();
    create!(NotificationChannel::factory() { minimum_severity: Severity::Warning }).await?;

    for number in 0..20_u8 {
        access_log::write_refusal(
            Some("noa@example.com"),
            "Mot de passe refusé",
            &visit([203, 0, 113, number]),
        )
        .await?;
    }
    assert!(sent(&http, 0).await.is_empty());

    for number in 20..120_u8 {
        access_log::write_refusal(
            Some("noa@example.com"),
            "Mot de passe refusé",
            &visit([203, 0, 113, number]),
        )
        .await?;
    }
    let [alert] = &sent(&http, 1).await[..] else {
        panic!("one warning")
    };
    assert!(alert.contains("Beaucoup de connexions refusées"), "{alert}");
    assert!(!alert.contains("noa@example.com"), "{alert}");

    Ok(())
}

#[laravel::test]
async fn passkeys_and_codes_are_announced(app: Application) -> laravel::Result<()> {
    let http = client::fake();
    create!(NotificationChannel::factory() { minimum_severity: Severity::Warning }).await?;
    let user = create!(User::factory() { name: "Noa", email: "noa@example.com", two_factor: TwoFactorCredentials::generate()? }).await?;

    access_log::write(
        &user,
        AccessEventKind::PasskeyAdded,
        Some("Téléphone"),
        &visit([203, 0, 113, 1]),
    )
    .await?;
    access_log::write(
        &user,
        AccessEventKind::PasskeyRemoved,
        Some("Téléphone"),
        &visit([203, 0, 113, 1]),
    )
    .await?;
    access_log::write(&user, AccessEventKind::SignedIn, None, &visit([203, 0, 113, 1])).await?;
    let mut alerts = sent(&http, 2).await;
    alerts.sort();
    assert_eq!(alerts.len(), 2);
    assert!(
        alerts
            .iter()
            .any(|alert| alert.contains("Clé d'accès ajoutée au compte de Noa"))
    );
    assert!(
        alerts
            .iter()
            .any(|alert| alert.contains("Clé d'accès supprimée du compte de Noa"))
    );

    // Somebody who has the password looks for the code.
    let login = sign_in(&app, "noa@example.com", "password").await;
    for _ in 0..8 {
        app.post("/two-factor-challenge")
            .with_cookies_from(&login)
            .form([("code", "123456")])
            .await;
        app.travel(61.seconds());
    }
    let alerts = sent(&http, 3).await;
    assert_eq!(alerts.len(), 3);
    assert!(
        alerts[2].contains("Codes refusés sur le compte de Noa"),
        "{}",
        alerts[2]
    );
    assert!(!alerts[2].contains("123456"));

    Ok(())
}
