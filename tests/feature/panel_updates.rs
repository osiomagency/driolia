use laravel::http::client;
use laravel::testing::prelude::*;
use serde_json::{Value, json};

use app::models::{PanelUpdates, Permission, Role, User};
use app::services::panel_updates::INSTALLED_VERSION;

const RELEASES: &str = "api.github.com/repos/osiomagency/driolia/releases*";
const BANNER: &str = "du panel est disponible.";

fn release(tag: &str) -> Value {
    json!({ "tag_name": tag, "draft": false, "prerelease": false })
}

/// An account with every permission, but not an administrator.
async fn member() -> laravel::Result<User> {
    let role = Role::factory()
        .allowing(&Permission::all().collect::<Vec<_>>())
        .create()
        .await?;

    User::factory().with_role(&role).create().await
}

async fn look_for_updates(app: &Application) {
    app.command("panel:updates").await.assert_successful();
}

#[laravel::test]
async fn administrators_see_the_newest_published_version(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let member = member().await?;
    let http = client::fake().with(
        RELEASES,
        json!([
            release("grafana-v2000.0.0"),
            release("v999.9.0"),
            release("v999.10.0"),
            release("v0.1.0"),
            { "tag_name": "v1000.0.0", "draft": true, "prerelease": false },
            { "tag_name": "v1001.0.0", "draft": false, "prerelease": true },
            release("v1002.0.0-beta"),
        ]),
    );

    app.get("/").acting_as(&admin).await.assert_ok().assert_dont_see(BANNER);
    look_for_updates(&app).await;
    http.assert_sent_count(1);

    app.get("/")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see(&format!("La version 999.10.0 {BANNER}"))
        .assert_see(&format!("Tu as la {INSTALLED_VERSION}."))
        .assert_see("https://github.com/osiomagency/driolia/releases/tag/v999.10.0");
    app.get("/")
        .acting_as(&member)
        .await
        .assert_ok()
        .assert_dont_see(BANNER);
    app.get("/settings/mail")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("La version 999.10.0 est disponible.");

    Ok(())
}

#[laravel::test]
async fn the_installed_version_is_not_announced(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let _http = client::fake().with(RELEASES, json!([release(&format!("v{INSTALLED_VERSION}"))]));

    look_for_updates(&app).await;

    app.get("/").acting_as(&admin).await.assert_ok().assert_dont_see(BANNER);
    app.get("/settings/mail")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("Le panel est à jour.");

    Ok(())
}

#[laravel::test]
async fn github_is_asked_once_a_day_and_again_after_a_failure(app: Application) -> laravel::Result<()> {
    let http = client::fake().with(
        RELEASES,
        client::sequence()
            .push(json!([release("v999.0.0")]))
            .push(503)
            .push(json!([release("v999.1.0")])),
    );

    look_for_updates(&app).await;
    app.travel(23.hours());
    look_for_updates(&app).await;
    http.assert_sent_count(1);

    app.travel(2.hours());
    look_for_updates(&app).await;
    let updates = PanelUpdates::query().sole().await?;
    assert_eq!(updates.error.as_deref(), Some("GitHub a répondu 503."));
    assert_eq!(updates.latest_version.as_deref(), Some("999.0.0"));

    look_for_updates(&app).await;
    let updates = PanelUpdates::query().sole().await?;
    assert_eq!(updates.error, None);
    assert_eq!(updates.latest_version.as_deref(), Some("999.1.0"));
    http.assert_sent_count(3);

    Ok(())
}

#[laravel::test]
async fn turning_it_off_hides_the_banner_and_stops_the_requests(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let http = client::fake().with(RELEASES, json!([release("v999.0.0")]));
    look_for_updates(&app).await;

    app.put("/settings/updates")
        .acting_as(&admin)
        .await
        .assert_redirect_to("/settings/mail")
        .assert_session_has("status", "Le panel ne cherchera plus ses nouvelles versions.");
    app.travel(2.days());
    look_for_updates(&app).await;
    app.post("/settings/updates/check").acting_as(&admin).await;
    http.assert_sent_count(1);
    app.get("/").acting_as(&admin).await.assert_ok().assert_dont_see(BANNER);
    app.get("/settings/mail")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("La vérification est coupée.")
        .assert_dont_see("Vérifier maintenant");

    app.put("/settings/updates")
        .form([("is_enabled", "1")])
        .acting_as(&admin)
        .await
        .assert_redirect_to("/settings/mail");
    look_for_updates(&app).await;
    http.assert_sent_count(2);

    Ok(())
}

#[laravel::test]
async fn an_administrator_can_check_right_away_and_reads_why_it_failed(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let _http = client::fake().with(RELEASES, client::failed_connection());

    app.post("/settings/updates/check")
        .acting_as(&admin)
        .await
        .assert_redirect_to("/settings/mail");
    app.get("/settings/mail")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("La dernière vérification a échoué.")
        .assert_see("GitHub est injoignable")
        .assert_see("Pas encore vérifié.");

    Ok(())
}

#[laravel::test]
async fn only_administrators_change_it(app: Application) -> laravel::Result<()> {
    let member = member().await?;
    let http = client::fake();

    app.put("/settings/updates").acting_as(&member).await.assert_forbidden();
    app.post("/settings/updates/check")
        .acting_as(&member)
        .await
        .assert_forbidden();
    http.assert_nothing_sent();

    Ok(())
}
