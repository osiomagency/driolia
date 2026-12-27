use laravel::auth::TwoFactorCredentials;
use laravel::db::Json;
use laravel::http::client;
use laravel::model::{create, update};
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};

use app::models::{
    AccessEvent, AccessEventKind, AccessRules, NotificationChannel, Permission, Role, Severity, SignInLevel, User,
};

use crate::access_log::sent;

/// The rules of a new panel, as the form sends them.
fn form<'a>(changes: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut form = vec![
        ("sign_in", "password"),
        ("idle_minutes", "720"),
        ("allowed_networks", ""),
        ("warns_of_new_devices", "1"),
    ];

    for (name, value) in changes {
        form.retain(|(kept, _)| kept != name);
        form.push((name, value));
    }

    form
}

fn save(app: &Application, user: &User, changes: &[(&str, &str)]) -> TestRequest {
    app.put("/access-rules")
        .from("/access-rules")
        .acting_as(user)
        .form(form(changes))
}

fn has_error(response: &TestResponse, field: &str, message: &str) {
    response.assert_invalid_messages(&[(field, message)]);
}

fn public_app() -> Application {
    app::testing::configure()
        .with_env("APP_URL", "https://panel.example.com")
        .create()
}

#[laravel::test]
async fn the_page_shows_the_rules_in_force_and_the_way_back(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    User::factory().create().await?;

    app.get("/access-rules")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("Tu viens de")
        .assert_see("127.0.0.1")
        .assert_see("Ajoute d'abord une clé d'accès à ton compte.")
        .assert_see("Aucun canal n'est configuré")
        .assert_see("laravel panel:access --reset");

    NotificationChannel::factory().create().await?;
    app.get("/access-rules")
        .acting_as(&admin)
        .await
        .assert_dont_see("Aucun canal n'est configuré");

    Ok(())
}

#[laravel::test]
async fn the_rules_are_saved_logged_and_announced(app: Application) -> laravel::Result<()> {
    let http = client::fake();
    let admin = create!(User::factory() { name: "Noa" }).await?;
    create!(NotificationChannel::factory() { minimum_severity: Severity::Warning }).await?;

    save(
        &app,
        &admin,
        &[
            ("idle_minutes", "120"),
            ("allowed_networks", "127.0.0.1\n203.0.113.9/24  2001:db8::1"),
        ],
    )
    .await
    .assert_redirect_to("/access-rules")
    .assert_session_has("status", "Règles enregistrées. Elles s'appliquent tout de suite.");

    let rules = AccessRules::current().await?.unwrap();
    assert_eq!(rules.idle_minutes, 120);
    assert_eq!(*rules.allowed_networks, ["127.0.0.1", "203.0.113.0/24", "2001:db8::1"]);

    let event = AccessEvent::query().sole().await?;
    assert_eq!(
        (event.kind, event.user_id),
        (AccessEventKind::RulesChanged, Some(admin.id))
    );
    assert_eq!(
        event.detail.as_deref(),
        Some("session inutilisée fermée après 2 heures, 3 adresses autorisées")
    );

    let [alert] = &sent(&http, 1).await[..] else {
        panic!("one warning")
    };
    assert!(alert.contains("Règles de connexion changées par Noa"), "{alert}");

    // Saving the same thing again tells nobody.
    save(
        &app,
        &admin,
        &[
            ("idle_minutes", "120"),
            ("allowed_networks", "127.0.0.1\n203.0.113.0/24\n2001:db8::1"),
        ],
    )
    .await
    .assert_session_has("status", "Rien n'a changé.");
    assert_eq!(AccessEvent::query().count().await?, 1);
    assert_eq!(AccessRules::query().count().await?, 1);

    Ok(())
}

#[laravel::test]
async fn a_list_that_would_lock_its_author_out_is_refused(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;

    has_error(
        &save(&app, &admin, &[("allowed_networks", "203.0.113.7")])
            .with_ip([198, 51, 100, 9])
            .await,
        "allowed_networks",
        "Ton adresse actuelle, 198.51.100.9, n'est pas dans la liste",
    );
    // What a stranger to the proxies says about itself changes nothing.
    has_error(
        &save(&app, &admin, &[("allowed_networks", "203.0.113.7")])
            .with_ip([198, 51, 100, 9])
            .header("X-Forwarded-For", "203.0.113.7")
            .await,
        "allowed_networks",
        "Ton adresse actuelle, 198.51.100.9, n'est pas dans la liste",
    );
    has_error(
        &save(&app, &admin, &[("allowed_networks", "maison")]).await,
        "allowed_networks",
        "« maison » n'est ni une adresse IP ni un bloc",
    );
    has_error(
        &save(&app, &admin, &[("allowed_networks", "0.0.0.0/0")]).await,
        "allowed_networks",
        "ouvre le panel à tout le monde",
    );
    has_error(
        &save(&app, &admin, &[("allowed_networks", "<script>alert(1)</script>")]).await,
        "allowed_networks",
        "n'est ni une adresse IP",
    );
    assert!(AccessRules::current().await?.is_none());

    save(&app, &admin, &[("allowed_networks", "198.51.100.0/24")])
        .with_ip([198, 51, 100, 9])
        .await
        .assert_redirect_to("/access-rules");
    app.get("/login").await.assert_forbidden();

    Ok(())
}

#[laravel::test(app = public_app)]
async fn no_list_while_a_proxy_hides_the_visitors(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;

    app.get("/access-rules")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("Le panel ne voit pas d'où viennent les visiteurs.");
    has_error(
        &save(&app, &admin, &[("allowed_networks", "127.0.0.1")]).await,
        "allowed_networks",
        "renseigne d'abord PANEL_TRUSTED_PROXIES",
    );

    Ok(())
}

#[laravel::test]
async fn a_level_is_only_asked_by_who_already_satisfies_it(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;

    for level in ["two_steps", "passkey"] {
        has_error(
            &save(&app, &admin, &[("sign_in", level)]).await,
            "sign_in",
            "Ton propre compte ne remplit pas encore cette condition.",
        );
    }
    save(&app, &admin, &[("sign_in", "rien")])
        .await
        .assert_redirect_back_with_errors(&["sign_in"]);
    save(&app, &admin, &[("idle_minutes", "999999")])
        .await
        .assert_redirect_back_with_errors(&["idle_minutes"]);
    assert_eq!(AccessRules::sign_in_level().await?, SignInLevel::Password);

    // Below the rule in force, an administrator does not reach this page: only complying opens it.
    create!(AccessRules {
        sign_in: SignInLevel::Passkey,
        idle_minutes: 720,
        warns_of_new_devices: true,
    })
    .await?;
    save(&app, &admin, &[("sign_in", "two_steps")])
        .await
        .assert_redirect_to("/sign-in-requirement");
    assert_eq!(AccessRules::sign_in_level().await?, SignInLevel::Passkey);

    Ok(())
}

#[laravel::test]
async fn an_account_with_a_second_step_may_ask_it_of_everybody(app: Application) -> laravel::Result<()> {
    let credentials = TwoFactorCredentials::generate()?;
    let admin = create!(User::factory() { two_factor: &credentials }).await?;
    User::factory().create().await?;

    app.get("/access-rules")
        .acting_as(&admin)
        .await
        .assert_see("1 compte devra s'y conformer à sa prochaine visite.");

    save(&app, &admin, &[("sign_in", "two_steps")])
        .await
        .assert_redirect_to("/access-rules");

    assert_eq!(AccessRules::sign_in_level().await?, SignInLevel::TwoSteps);

    Ok(())
}

#[laravel::test]
async fn only_an_administrator_changes_what_holds_for_administrators(app: Application) -> laravel::Result<()> {
    let role = Role::factory().allowing(&[Permission::ManageUsers]).create().await?;
    let manager = User::factory().with_role(&role).create().await?;
    let viewer = User::factory().viewer().create().await?;

    app.get("/access-rules")
        .acting_as(&manager)
        .await
        .assert_ok()
        .assert_see("Seul un administrateur peut changer ces règles");
    save(&app, &manager, &[("idle_minutes", "30")]).await.assert_forbidden();
    save(&app, &viewer, &[("idle_minutes", "30")]).await.assert_forbidden();
    app.put("/access-rules")
        .form(form(&[]))
        .await
        .assert_redirect_to("/login");

    assert!(AccessRules::current().await?.is_none());

    Ok(())
}

#[laravel::test]
async fn the_command_opens_the_panel_again(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    create!(AccessRules {
        sign_in: SignInLevel::Passkey,
        idle_minutes: 30,
        allowed_networks: Json(vec!["203.0.113.7".to_owned()]),
        warns_of_new_devices: false,
    })
    .await?;
    app.get("/login").await.assert_forbidden();

    app.command("panel:access")
        .await
        .assert_successful()
        .assert_output_contains("Adresses autorisées : 203.0.113.7")
        .assert_output_contains("seulement avec une clé d'accès")
        .assert_output_contains("laravel panel:access --reset");
    app.get("/login").await.assert_forbidden();

    app.command("panel:access --reset")
        .await
        .assert_successful()
        .assert_error_output_contains("Règles de connexion remises à zéro.")
        .assert_output_contains("Adresses autorisées : toutes")
        .assert_output_contains("un mot de passe suffit");

    app.get("/login").await.assert_ok();
    assert!(AccessRules::current().await?.is_none());
    let event = AccessEvent::query().sole().await?;
    assert_eq!((event.kind, event.user_id), (AccessEventKind::RulesChanged, None));

    Ok(())
}

#[laravel::test]
async fn the_reset_also_forgets_the_failed_attempts(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { email: "noa@example.com" }).await?;
    let sign_in = |password: &'static str, from: u8| {
        app.post("/login")
            .with_ip([198, 51, 100, from])
            .form([("email", "noa@example.com"), ("password", password)])
    };

    for number in 0..12 {
        sign_in("mauvais", number).await;
    }
    sign_in("password", 100).await.assert_guest();

    app.command("panel:access --reset").await.assert_successful();
    sign_in("password", 100).await.assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test]
async fn an_unused_session_ends_even_when_it_is_remembered(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    create!(AccessRules {
        sign_in: SignInLevel::Password,
        idle_minutes: 30,
        warns_of_new_devices: true,
    })
    .await?;
    app.freeze_time();
    let session = app
        .post("/login")
        .form([
            ("email", "noa@example.com"),
            ("password", "password"),
            ("remember", "1"),
        ])
        .await;

    app.travel(29.minutes());
    app.get("/account").with_cookies_from(&session).await.assert_ok();
    app.travel(29.minutes());
    app.get("/account").with_cookies_from(&session).await.assert_ok();
    app.travel(30.minutes());
    app.get("/account")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/login")
        .assert_session_has(
            "status",
            "Session fermée après 30 minutes sans utilisation. Reconnecte-toi.",
        );
    app.get("/account")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn a_session_ends_after_two_weeks_even_when_it_is_used_every_hour(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    app.freeze_time();
    let session = app
        .post("/login")
        .form([
            ("email", "noa@example.com"),
            ("password", "password"),
            ("remember", "1"),
        ])
        .await;

    for _ in 0..(14 * 24 / 8 - 1) {
        app.travel(8.hours());
        app.get("/account").with_cookies_from(&session).await.assert_ok();
    }

    app.travel(8.hours());
    app.get("/account")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/login")
        .assert_session_has("status", "Une session dure 14 jours au plus. Reconnecte-toi.");

    Ok(())
}

#[laravel::test]
async fn staying_signed_in_only_keeps_the_cookie_when_the_browser_closes(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    let cookies = |response: &TestResponse| -> Vec<String> {
        response
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|cookie| cookie.to_str().unwrap().to_owned())
            .collect()
    };
    let sign_in = |remember: &'static str| {
        app.post("/login").header("Cookie", "remember_web=ancien").form([
            ("email", "noa@example.com"),
            ("password", "password"),
            ("remember", remember),
        ])
    };

    let brief = cookies(&sign_in("0").await);
    let kept = cookies(&sign_in("1").await);
    let session = |cookies: &[String]| {
        cookies
            .iter()
            .find(|cookie| cookie.split('=').next().unwrap().ends_with("_session"))
            .cloned()
            .unwrap()
    };

    assert!(!session(&brief).contains("Max-Age"), "{brief:?}");
    assert!(session(&kept).contains("; Max-Age=1209600"), "{kept:?}");

    for cookies in [brief, kept] {
        let remember: Vec<_> = cookies
            .iter()
            .filter(|cookie| cookie.starts_with("remember_web="))
            .collect();
        assert_eq!(remember.len(), 1, "only the order to forget the old one");
        assert!(remember[0].starts_with("remember_web=;") && remember[0].contains("Max-Age=0"));
    }

    Ok(())
}

#[laravel::test]
async fn a_panel_that_refreshes_itself_reloads_the_page_when_the_session_is_over(
    app: Application,
) -> laravel::Result<()> {
    User::factory().create().await?;

    app.get("/")
        .header("HX-Request", "true")
        .await
        .assert_unauthorized()
        .assert_header("hx-refresh", "true");

    Ok(())
}

#[laravel::test]
async fn the_rules_survive_an_account_that_changes_role(app: Application) -> laravel::Result<()> {
    let mut admin = User::factory().create().await?;
    update!(admin { role_id: Role::VIEWER }).await?;

    save(&app, &admin, &[("idle_minutes", "30")]).await.assert_forbidden();

    Ok(())
}
