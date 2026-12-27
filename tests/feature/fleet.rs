use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{Server, User};

#[laravel::test]
async fn the_page_offers_the_servers_that_were_connected_at_least_once(app: Application) -> laravel::Result<()> {
    let online = create!(Server::factory() { name: "web-en-ligne" }).await?;
    create!(Server::factory().offline() { name: "web-en-panne" }).await?;
    create!(Server::factory().pending() { name: "web-en-attente" }).await?;

    let response = app.get("/fleet").acting_as(&User::factory().create().await?).await;

    response
        .assert_ok()
        .assert_view_is("fleet.show")
        .assert_view_has("servers.0.name", "web-en-ligne")
        .assert_view_has("servers.0.is_online", true)
        .assert_view_has("servers.1.name", "web-en-panne")
        .assert_view_has("servers.1.is_online", false)
        .assert_see_html(&format!("/servers/{}/commands\" checked>", online.id))
        .assert_see_html(r#"<span class="text-xs text-bad">hors ligne</span>"#);

    assert!(!response.text().contains(r#"data-name="web-en-attente""#));
    assert_eq!(response.text().matches(" checked>").count(), 1);

    Ok(())
}

#[laravel::test]
async fn the_page_explains_that_no_server_is_connected(app: Application) -> laravel::Result<()> {
    Server::factory().pending().create().await?;

    app.get("/fleet")
        .acting_as(&User::factory().create().await?)
        .await
        .assert_ok()
        .assert_see("Aucun serveur connecté pour l'instant.")
        .assert_dont_see_html("data-fleet-form");

    Ok(())
}

#[laravel::test]
async fn guests_are_sent_to_the_login_page(app: Application) {
    app.get("/fleet").await.assert_redirect_to("/login");
}
