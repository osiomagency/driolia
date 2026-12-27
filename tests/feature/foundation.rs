use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{AlertRule, Monitor, Problem, Server, User};
use app::support::collector;

#[laravel::test]
async fn guests_are_sent_to_the_login_page(app: Application) {
    app.get("/").await.assert_redirect_to("/login");
}

#[laravel::test]
async fn unknown_pages_are_not_found(app: Application) {
    app.get("/nowhere").await.assert_not_found();
}

#[laravel::test]
async fn the_panel_starts_with_its_default_rules_and_factories_work(_app: Application) -> laravel::Result<()> {
    assert_eq!(AlertRule::query().count().await?, 20);

    let rule = AlertRule::query().order_by(AlertRule::id).first().await?.unwrap();
    assert_eq!(rule.metric, "up");

    let server = Server::factory().create().await?;
    Server::factory().pending().create().await?;
    Server::factory().offline().create().await?;
    Monitor::factory().tcp("db.example.com:5432").create().await?;
    create!(Problem::factory() { server: &server }).await?;
    User::factory().create().await?;

    assert_eq!(server.metric("cpu.usage"), Some(12.0));
    assert_eq!(server.filesystems()[0].mount, "/");

    Ok(())
}

#[laravel::test]
async fn the_sidebar_lists_every_server_and_marks_the_open_page(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = create!(Server::factory() { name: "web-1" }).await?;
    create!(Server::factory().pending() { name: "web-2" }).await?;
    create!(Problem::factory() { server: &server }).await?;

    let page = app.get(format!("/servers/{}", server.id)).acting_as(&user).await;

    page.assert_ok()
        .assert_see_text_in_order(&["Problèmes", "1 en cours", "web-1", "web-2"])
        .assert_see_html(&format!(
            r#"href="http://localhost:8000/servers/{}" class="nav-item" aria-current="page""#,
            server.id
        ));
    assert_eq!(
        page.text().matches(r#"class="nav-item" aria-current="page""#).count(),
        1
    );

    app.get("/")
        .acting_as(&user)
        .await
        .assert_see_html(r#"href="http://localhost:8000" class="nav-item" aria-current="page""#);

    Ok(())
}

#[laravel::test]
async fn the_panel_warns_when_the_collection_is_stopped(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let warning = "La collecte automatique est arrêtée.";
    Server::factory().pending().create().await?;

    app.get("/").acting_as(&user).await.assert_dont_see(warning);

    Server::factory().create().await?;

    app.get("/").acting_as(&user).await.assert_see(warning);

    collector::mark_as_running().await?;

    app.get("/").acting_as(&user).await.assert_dont_see(warning);

    app.travel(10.minutes());

    app.get("/").acting_as(&user).await.assert_see(warning);

    Ok(())
}
