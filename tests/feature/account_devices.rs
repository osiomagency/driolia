use laravel::model::create;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;

use app::models::{AccessEvent, AccessEventKind, KnownDevice, Permission, Role, User};
use app::services::devices;

const PHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";
const COMPUTER: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";

/// The sessions of the panel are in the database: those of the other tests are not.
fn app_with_stored_sessions() -> Application {
    app::testing::configure()
        .with_env("SESSION_DRIVER", "database")
        .create()
}

async fn sign_in(app: &Application, email: &str, browser: &str) -> TestResponse {
    let response = app
        .post("/login")
        .header("User-Agent", browser)
        .form([("email", email), ("password", "password"), ("remember", "1")])
        .await;
    response.assert_redirect_to("/");

    response
}

async fn session_ids() -> laravel::Result<Vec<String>> {
    laravel::db::table("sessions").pluck("id").await
}

/// The references on the page, which are what the forms send.
fn references(page: &TestResponse) -> Vec<String> {
    page.text()
        .split("name=\"device\" value=\"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap().to_owned())
        .collect()
}

#[laravel::test(app = app_with_stored_sessions)]
async fn it_lists_the_open_sessions_without_giving_them_away(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    create!(User::factory() { email: "lea@example.com" }).await?;
    sign_in(&app, "noa@example.com", PHONE).await;
    sign_in(
        &app,
        "lea@example.com",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Gecko/20100101 Firefox/133.0",
    )
    .await;
    let computer = sign_in(&app, "noa@example.com", COMPUTER).await;

    let page = app.get("/account/devices").with_cookies_from(&computer).await;
    page.assert_ok()
        .assert_see("Cet appareil")
        .assert_see("Firefox sur Linux")
        .assert_see("Safari sur iPhone")
        .assert_dont_see("macOS");
    assert_eq!(references(&page).len(), 1);

    let text = page.text();
    let ids = session_ids().await?;
    assert!(ids.len() >= 3);
    assert!(ids.iter().all(|id| !text.contains(id.as_str())));

    Ok(())
}

#[laravel::test(app = app_with_stored_sessions)]
async fn closing_a_device_takes_effect_at_once(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    let phone = sign_in(&app, "noa@example.com", PHONE).await;
    let computer = sign_in(&app, "noa@example.com", COMPUTER).await;
    app.get("/account")
        .header("User-Agent", PHONE)
        .with_cookies_from(&phone)
        .await
        .assert_ok();

    let page = app.get("/account/devices").with_cookies_from(&computer).await;
    let [reference] = &references(&page)[..] else {
        panic!("one other device")
    };
    app.delete("/account/devices")
        .with_cookies_from(&computer)
        .form([("device", reference)])
        .await
        .assert_redirect_to("/account/devices")
        .assert_session_has("status", "Appareil déconnecté : Safari sur iPhone.");

    // "Rester connecté" was ticked: it opens nothing any more.
    app.get("/account")
        .with_cookies_from(&phone)
        .await
        .assert_redirect_to("/login");
    app.get("/account").with_cookies_from(&computer).await.assert_ok();
    assert_eq!(KnownDevice::query().count().await?, 1);

    let event = AccessEvent::query()
        .filter(AccessEvent::kind.eq(AccessEventKind::DeviceSignedOut))
        .sole()
        .await?;
    assert_eq!(event.detail.as_deref(), Some("Safari sur iPhone"));

    app.delete("/account/devices")
        .with_cookies_from(&computer)
        .form([("device", reference)])
        .await
        .assert_session_has("status", "Cet appareil était déjà déconnecté.");

    Ok(())
}

#[laravel::test(app = app_with_stored_sessions)]
async fn all_the_others_close_together(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    let others = [
        sign_in(&app, "noa@example.com", PHONE).await,
        sign_in(&app, "noa@example.com", PHONE).await,
    ];
    let computer = sign_in(&app, "noa@example.com", COMPUTER).await;

    app.delete("/account/devices")
        .with_cookies_from(&computer)
        .await
        .assert_session_has("status", "Tes autres appareils sont déconnectés.");

    for other in &others {
        app.get("/account")
            .with_cookies_from(other)
            .await
            .assert_redirect_to("/login");
    }
    app.get("/account").with_cookies_from(&computer).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app_with_stored_sessions)]
async fn nobody_closes_what_is_not_theirs(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    create!(User::factory() { email: "lea@example.com" }).await?;
    let lea = sign_in(&app, "lea@example.com", PHONE).await;
    let ids = session_ids().await?;
    let noa = sign_in(&app, "noa@example.com", COMPUTER).await;

    for id in &ids {
        for sent in [
            id.clone(),
            devices::reference(id),
            String::new(),
            "' OR 1=1 --".to_owned(),
        ] {
            app.delete("/account/devices")
                .with_cookies_from(&noa)
                .form([("device", sent)])
                .await;
        }
    }

    app.get("/account").with_cookies_from(&lea).await.assert_ok();
    app.get("/account").with_cookies_from(&noa).await.assert_ok();
    app.get("/account/devices").await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test(app = app_with_stored_sessions)]
async fn a_new_password_closes_the_others_and_keeps_this_one(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    let phone = sign_in(&app, "noa@example.com", PHONE).await;
    let computer = sign_in(&app, "noa@example.com", COMPUTER).await;

    let changed = app
        .put("/account/password")
        .with_cookies_from(&computer)
        .form([
            ("current_password", "password"),
            ("password", "une-longue-phrase-2"),
            ("password_confirmation", "une-longue-phrase-2"),
        ])
        .await;

    app.get("/account")
        .with_cookies_from(&phone)
        .await
        .assert_redirect_to("/login");
    app.get("/account/devices")
        .with_cookies_from(&changed)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = app_with_stored_sessions)]
async fn an_administrator_closes_the_sessions_of_an_account(app: Application) -> laravel::Result<()> {
    let admin = create!(User::factory() { email: "noa@example.com" }).await?;
    let lea = create!(User::factory().viewer() { email: "lea@example.com", name: "Léa" }).await?;
    let phone = sign_in(&app, "lea@example.com", PHONE).await;

    app.delete(format!("/users/{}/devices", lea.id))
        .acting_as(&admin)
        .await
        .assert_redirect_to("/users")
        .assert_session_has("status", "Léa : un appareil déconnecté.");
    app.get("/account")
        .with_cookies_from(&phone)
        .await
        .assert_redirect_to("/login");

    app.delete(format!("/users/{}/devices", admin.id))
        .acting_as(&admin)
        .await
        .assert_forbidden();

    Ok(())
}

#[laravel::test(app = app_with_stored_sessions)]
async fn nobody_acts_on_more_rights_than_their_own(app: Application) -> laravel::Result<()> {
    let role = Role::factory().allowing(&[Permission::ManageUsers]).create().await?;
    let manager = User::factory().with_role(&role).create().await?;
    let viewer = User::factory().viewer().create().await?;
    let admin = create!(User::factory() { email: "noa@example.com" }).await?;
    let session = sign_in(&app, "noa@example.com", COMPUTER).await;
    let url = format!("/users/{}/devices", admin.id);

    app.delete(&url).acting_as(&manager).await.assert_forbidden();
    app.delete(&url).acting_as(&viewer).await.assert_forbidden();
    app.delete(&url).await.assert_redirect_to("/login");

    app.get("/account").with_cookies_from(&session).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app_with_stored_sessions)]
async fn what_is_over_is_pruned(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    app.get("/login").await.assert_ok();
    let session = sign_in(&app, "noa@example.com", COMPUTER).await;
    let before = session_ids().await?.len();

    app.travel(3.hours());
    app.command("access:prune").await.assert_successful();
    assert!(session_ids().await?.len() < before);
    app.get("/account").with_cookies_from(&session).await.assert_ok();

    app.travel(13.hours());
    app.command("access:prune").await.assert_successful();
    assert!(session_ids().await?.is_empty());
    assert_eq!(KnownDevice::query().count().await?, 1);

    app.travel(401.days());
    app.command("access:prune").await.assert_successful();
    assert_eq!(KnownDevice::query().count().await?, 0);

    Ok(())
}
