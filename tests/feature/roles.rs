use laravel::auth::social::{self, Provider};
use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{CommandLog, Monitor, Problem, Role, Server, ServerGroup, User};
use app::testing::fake_ssh;

fn app_with_allow_list() -> Application {
    app::testing::configure()
        .with_envs([("GITHUB_CLIENT_ID", "id"), ("GITHUB_CLIENT_SECRET", "secret")])
        .with_env("PANEL_ALLOWED_EMAILS", "owner@example.com, second@example.com")
        .create()
}

#[laravel::test]
async fn a_viewer_sees_the_state_of_the_servers(app: Application) -> laravel::Result<()> {
    let viewer = User::factory().viewer().create().await?;
    let server = create!(Server::factory() { name: "web-1" }).await?;
    let monitor = Monitor::factory().create().await?;
    create!(Problem::factory() { server: &server }).await?;
    create!(CommandLog::factory() { server: &server, command: "echo secret" }).await?;

    for path in [
        "/".to_owned(),
        "/problems".to_owned(),
        "/analytics".to_owned(),
        "/monitors".to_owned(),
        "/account".to_owned(),
        format!("/monitors/{}", monitor.id),
        format!("/servers/{}", server.id),
        format!("/servers/{}?tab=metrics", server.id),
    ] {
        app.get(&path)
            .acting_as(&viewer)
            .await
            .assert_ok()
            .assert_dont_see("echo secret")
            .assert_dont_see("Ajouter un serveur")
            .assert_dont_see("Commande groupée")
            .assert_dont_see("Redémarrer")
            .assert_dont_see("Prendre en charge")
            .assert_dont_see("Ajouter une sonde");
    }

    Ok(())
}

#[laravel::test]
async fn the_tabs_that_can_hold_secrets_are_closed_to_a_viewer(app: Application) -> laravel::Result<()> {
    let viewer = User::factory().viewer().create().await?;
    let server = Server::factory().create().await?;
    create!(CommandLog::factory() { server: &server, command: "echo secret" }).await?;

    for tab in ["terminal", "history", "settings", "security", "firewall", "ssh_access"] {
        app.get(format!("/servers/{}?tab={tab}", server.id))
            .acting_as(&viewer)
            .await
            .assert_ok()
            .assert_view_has("tab", "overview")
            .assert_dont_see("echo secret");
    }

    let pending = create!(Server::factory().pending() { connect_token: "jeton-secret" }).await?;
    app.get(format!("/servers/{}", pending.id))
        .acting_as(&viewer)
        .await
        .assert_ok()
        .assert_dont_see("jeton-secret")
        .assert_see("Un administrateur doit terminer la connexion.");

    Ok(())
}

#[laravel::test]
async fn a_viewer_changes_nothing(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let viewer = User::factory().viewer().create().await?;
    let other = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let group = ServerGroup::factory().create().await?;
    let monitor = Monitor::factory().create().await?;
    let problem = create!(Problem::factory() { server: &server }).await?;
    let page = format!("/servers/{}", server.id);

    for path in [
        "/servers/create",
        "/fleet",
        "/scheduled-commands",
        "/scheduled-commands/create",
        "/server-groups",
        "/alert-rules",
        "/custom-metrics",
        "/channels",
        "/users",
        "/monitors/create",
        &format!("{page}/services/logs?unit=nginx.service"),
        &format!("{page}/containers/logs?container=web"),
        &format!("/monitors/{}/edit", monitor.id),
    ] {
        app.get(path).acting_as(&viewer).await.assert_forbidden();
    }

    for path in [
        "/servers",
        "/scheduled-commands",
        "/server-groups",
        "/alert-rules",
        "/custom-metrics",
        "/channels",
        "/users",
        "/monitors",
        &format!("{page}/reboot"),
        &format!("{page}/commands"),
        &format!("{page}/updates"),
        &format!("{page}/services"),
        &format!("{page}/containers"),
        &format!("{page}/maintenance"),
        &format!("/server-groups/{}/maintenance", group.id),
        &format!("/monitors/{}/check", monitor.id),
        &format!("/users/{}/link", other.id),
    ] {
        app.post(path).acting_as(&viewer).await.assert_forbidden();
    }

    for path in [
        page.clone(),
        format!("/problems/{}", problem.id),
        format!("/monitors/{}", monitor.id),
        format!("/users/{}", viewer.id),
        format!("/server-groups/{}", group.id),
    ] {
        app.put(&path)
            .acting_as(&viewer)
            .form([("role_id", Role::ADMIN)])
            .await
            .assert_forbidden();
    }

    for path in [
        page.clone(),
        format!("{page}/host-key"),
        format!("{page}/maintenance"),
        format!("/monitors/{}", monitor.id),
        format!("/users/{}", other.id),
        format!("/server-groups/{}", group.id),
    ] {
        app.delete(&path).acting_as(&viewer).await.assert_forbidden();
    }

    ssh.assert_nothing_ran();
    assert_eq!(User::find_or_fail(viewer.id).await?.role_id, Role::VIEWER);
    assert_eq!(Server::query().count().await?, 1);

    Ok(())
}

#[laravel::test]
async fn an_administrator_changes_the_role_of_the_others(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let other = create!(User::factory().viewer() { name: "Camille" }).await?;

    app.put(format!("/users/{}", other.id))
        .from("/users")
        .acting_as(&admin)
        .form([("role_id", Role::ADMIN)])
        .await
        .assert_redirect_back()
        .assert_session_has("status", "Camille : Administrateur.");
    assert!(User::find_or_fail(other.id).await?.is_admin());

    // An administrator always remains.
    app.put(format!("/users/{}", admin.id))
        .acting_as(&admin)
        .form([("role_id", Role::VIEWER)])
        .await
        .assert_forbidden();
    assert!(User::find_or_fail(admin.id).await?.is_admin());

    Ok(())
}

#[laravel::test(app = app_with_allow_list)]
async fn the_first_account_owns_the_panel_and_the_next_ones_look(app: Application) -> laravel::Result<()> {
    for (id, email, role_id) in [
        ("1", "owner@example.com", Role::ADMIN),
        ("2", "second@example.com", Role::VIEWER),
        // Signing in again does not change it.
        ("1", "owner@example.com", Role::ADMIN),
    ] {
        let _social = social::fake().with(Provider::GITHUB, social::User::fake(id).verified_email(email));
        app.get("/auth/github/callback").await.assert_redirect();

        let user = User::first_where(User::email.eq(email)).await?.unwrap();
        assert_eq!(user.role_id, role_id);
    }

    Ok(())
}
