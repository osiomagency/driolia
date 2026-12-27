use laravel::db;
use laravel::model::create;
use laravel::testing::prelude::*;

use app::http::handlers::servers;
use app::models::{CommandLog, Server, ServerStatus, User};

/// A panel that servers can call. It still opens under its local name from its own machine.
fn public_app() -> Application {
    app::testing::configure()
        .with_env("APP_URL", "https://panel.example.com")
        .create()
}

#[laravel::test]
async fn guests_cannot_manage_servers(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let path = format!("/servers/{}", server.id);
    let form = [("name", "web-1"), ("port", "22"), ("username", "root")];

    app.get("/servers/create").await.assert_redirect_to("/login");
    app.post("/servers").form(form).await.assert_redirect_to("/login");
    app.put(&path).form(form).await.assert_redirect_to("/login");
    app.delete(&path).await.assert_redirect_to("/login");
    app.delete(format!("{path}/host-key"))
        .await
        .assert_redirect_to("/login");

    let unchanged = server.fresh().await?.unwrap();

    assert_eq!(Server::query().count().await?, 1);
    assert_eq!((&unchanged.name, &unchanged.host_key), (&server.name, &server.host_key));

    Ok(())
}

#[laravel::test(app = public_app)]
async fn the_form_asks_for_an_address_when_servers_cannot_call_the_panel(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.get("http://localhost:8000/servers/create")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_view_is("servers.create")
        .assert_see("Créer et afficher la commande")
        .assert_see_html(r#"value="22""#)
        .assert_see_html(r#"value="root""#)
        .assert_dont_see("Laisse vide pour retenir l'adresse");

    app.get("https://panel.example.com/servers/create")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Laisse vide pour retenir l'adresse");

    Ok(())
}

#[laravel::test]
async fn adding_a_server_creates_it_pending_with_its_own_key_pair(app: Application) -> laravel::Result<()> {
    let response = app
        .post("/servers")
        .acting_as(&User::factory().create().await?)
        .form([
            ("name", "web-1"),
            ("host", "203.0.113.10"),
            ("port", "2222"),
            ("username", "deploy"),
        ])
        .await;

    let server = Server::query().sole().await?;

    response.assert_redirect_to_route(servers::show, &server);
    assert_eq!(server.status, ServerStatus::Pending);
    assert_eq!(
        (
            server.name.as_str(),
            server.host.as_deref(),
            server.port,
            server.username.as_str()
        ),
        ("web-1", Some("203.0.113.10"), 2222, "deploy")
    );
    assert!(server.public_key.starts_with("ssh-ed25519 "));
    assert!(server.public_key.ends_with(" driolia-panel"));
    assert!(server.private_key.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert_eq!(server.connect_token.as_deref().map(str::len), Some(48));
    assert_eq!(server.host_key, None);

    Ok(())
}

#[laravel::test]
async fn secrets_are_encrypted_and_never_serialized(app: Application) -> laravel::Result<()> {
    app.post("/servers")
        .acting_as(&User::factory().create().await?)
        .form([("name", "web-1"), ("host", ""), ("port", "22"), ("username", "root")])
        .await
        .assert_redirect();

    let server = Server::query().sole().await?;
    let stored: Option<String> = db::table("servers").value("private_key").await?;
    let shown = format!("{} {server:?}", serde_json::to_string(&server)?);

    assert_eq!(server.host, None);
    assert!(!stored.unwrap().contains("PRIVATE KEY"));
    assert!(!shown.contains("PRIVATE KEY"), "{shown}");
    assert!(!serde_json::to_string(&server)?.contains(server.connect_token.as_deref().unwrap()));

    Ok(())
}

#[laravel::test]
async fn an_empty_form_is_rejected_with_a_message_per_field(app: Application) -> laravel::Result<()> {
    app.post("/servers")
        .from("/servers/create")
        .acting_as(&User::factory().create().await?)
        .form([("name", ""), ("host", ""), ("port", ""), ("username", "")])
        .await
        .assert_redirect_back_with_errors(&["name", "port", "username"])
        .assert_valid(&["host"])
        .assert_invalid_messages(&[
            ("name", "Donne un nom à ce serveur."),
            ("port", "Indique le port SSH (22 par défaut)."),
            ("username", "Indique l'utilisateur SSH (root par défaut)."),
        ]);

    assert_eq!(Server::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn values_that_could_alter_a_command_are_rejected(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let address = "L'adresse doit être une IP ou un nom de domaine, sans http:// ni espace.";
    let username = "L'utilisateur SSH doit être un nom d'utilisateur Linux valide, par exemple root ou deploy.";
    let port = "Le port SSH doit être compris entre 1 et 65535.";

    for (field, value, message) in [
        ("host", "http://example.com", address),
        ("host", "example.com; reboot", address),
        ("host", "example.com\nexample.org", address),
        ("username", "root; reboot", username),
        ("username", "Root", username),
        ("username", "root\nadmin", username),
        ("port", "0", port),
        ("port", "65536", port),
        ("port", "ssh", "Le port SSH doit être un nombre."),
    ] {
        let mut form = vec![
            ("name", "web-1"),
            ("host", "203.0.113.10"),
            ("port", "22"),
            ("username", "root"),
        ];
        form.retain(|(name, _)| *name != field);
        form.push((field, value));

        app.post("/servers")
            .acting_as(&user)
            .form(form)
            .await
            .assert_invalid(&[field])
            .assert_invalid_messages(&[(field, message)]);
    }

    assert_eq!(Server::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn the_page_of_a_pending_server_shows_the_command_that_authorizes_its_key(
    app: Application,
) -> laravel::Result<()> {
    let server = create!(Server::factory().pending() { username: "deploy", host: None::<String> }).await?;

    app.get(format!("/servers/{}", server.id))
        .acting_as(&User::factory().create().await?)
        .await
        .assert_ok()
        .assert_view_is("servers.connect")
        .assert_see(&server.public_key)
        .assert_see("deploy@(adresse à renseigner):22")
        .assert_see("Tester la connexion")
        // The panel of the tests runs on a local address.
        .assert_dont_see("curl -fsSL")
        .assert_dont_see(server.private_key.as_str());

    Ok(())
}

#[laravel::test(app = public_app)]
async fn the_page_of_a_pending_server_offers_the_download_command_when_servers_can_reach_the_panel(
    app: Application,
) -> laravel::Result<()> {
    let server = Server::factory().pending().create().await?;

    app.get(format!("https://panel.example.com/servers/{}", server.id))
        .acting_as(&User::factory().create().await?)
        .await
        .assert_ok()
        .assert_see(&format!(
            "curl -fsSL 'https://panel.example.com/connect/{}' | sh",
            server.connect_token.as_deref().unwrap()
        ));

    Ok(())
}

#[laravel::test]
async fn the_settings_show_the_key_the_identity_and_the_maintenance(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = create!(Server::factory() { name: "web-1" }).await?;
    let silenced = create!(Server::factory() {
        host_key: None::<String>,
        maintenance_until: laravel::now().timestamp() + 2.hours(),
    })
    .await?;

    app.get(format!("/servers/{}?tab=settings", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see(&server.public_key)
        .assert_see(server.host_key.as_deref().unwrap())
        .assert_see("Oublier l'empreinte SSH de web-1 ?")
        .assert_see_in_order(&["1 heure", "4 heures", "1 jour", "7 jours"])
        .assert_dont_see("Reprendre les alertes");

    app.get(format!("/servers/{}?tab=settings", silenced.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Les alertes de ce serveur sont suspendues, reprise dans ")
        .assert_see("Reprendre les alertes")
        .assert_see("Aucune empreinte enregistrée.");

    Ok(())
}

#[laravel::test]
async fn changing_the_address_forgets_the_recorded_identity(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    for (host, port) in [("203.0.113.99", "22"), ("203.0.113.10", "2222"), ("", "22")] {
        let server = create!(Server::factory() { host: "203.0.113.10" }).await?;

        app.put(format!("/servers/{}", server.id))
            .acting_as(&user)
            .form([("name", "web-1"), ("host", host), ("port", port), ("username", "root")])
            .await
            .assert_redirect()
            .assert_session_has("status", "Réglages enregistrés.");

        let server = server.fresh().await?.unwrap();

        assert_eq!(server.host.unwrap_or_default(), host);
        assert_eq!(server.port.to_string(), port);
        assert_eq!(server.host_key, None);
    }

    Ok(())
}

#[laravel::test]
async fn renaming_a_server_keeps_the_recorded_identity(app: Application) -> laravel::Result<()> {
    let server = create!(Server::factory() { host: "203.0.113.10" }).await?;

    app.put(format!("/servers/{}", server.id))
        .acting_as(&User::factory().create().await?)
        .form([
            ("name", "nouveau-nom"),
            ("host", "203.0.113.10"),
            ("port", "22"),
            ("username", "root"),
        ])
        .await
        .assert_redirect();

    let renamed = server.fresh().await?.unwrap();

    assert_eq!(renamed.name, "nouveau-nom");
    assert_eq!(renamed.host_key, server.host_key);

    Ok(())
}

#[laravel::test]
async fn an_update_cannot_change_the_key_or_the_status_of_a_server(app: Application) -> laravel::Result<()> {
    let server = Server::factory().pending().create().await?;

    app.put(format!("/servers/{}", server.id))
        .acting_as(&User::factory().create().await?)
        .form([
            ("name", "web-1"),
            ("host", "203.0.113.10"),
            ("port", "22"),
            ("username", "root"),
            ("status", "online"),
            ("public_key", "ssh-ed25519 ATTACKER"),
            ("private_key", "attacker-key"),
            ("host_key", "ssh-ed25519 ATTACKER"),
        ])
        .await
        .assert_redirect();

    let updated = server.fresh().await?.unwrap();

    assert_eq!(updated.status, ServerStatus::Pending);
    assert_eq!(updated.public_key, server.public_key);
    assert_eq!(updated.private_key.as_str(), "test-private-key");
    assert_eq!(updated.host_key, None);

    Ok(())
}

#[laravel::test]
async fn forgetting_the_identity_clears_it(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;

    app.delete(format!("/servers/{}/host-key", server.id))
        .acting_as(&User::factory().create().await?)
        .await
        .assert_redirect()
        .assert_session_has(
            "status",
            "Empreinte SSH oubliée. La prochaine connexion enregistrera celle que le serveur présente.",
        );

    assert_eq!(server.fresh().await?.unwrap().host_key, None);

    Ok(())
}

#[laravel::test]
async fn removing_a_server_deletes_it_with_its_history(app: Application) -> laravel::Result<()> {
    let server = create!(Server::factory() { name: "web-1" }).await?;
    create!(CommandLog::factory() { server: &server }).await?;

    app.delete(format!("/servers/{}", server.id))
        .acting_as(&User::factory().create().await?)
        .await
        .assert_redirect_to("/")
        .assert_session_has(
            "status",
            "web-1 a été retiré du panel. Pense à supprimer la clé « driolia-panel » de son fichier authorized_keys.",
        );

    assert_eq!(Server::query().count().await?, 0);
    assert_eq!(CommandLog::query().count().await?, 0);

    Ok(())
}
