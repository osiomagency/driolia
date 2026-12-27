use laravel::model::create;
use laravel::testing::prelude::*;

use app::http::handlers::server_groups;
use app::models::{AlertRule, Problem, ProblemState, Server, ServerGroup, User};
use app::support::scope::Scope;

async fn group_of(server: &Server) -> laravel::Result<Option<i64>> {
    Ok(Server::find_or_fail(server.id).await?.server_group_id)
}

#[laravel::test]
async fn guests_cannot_see_the_groups(app: Application) -> laravel::Result<()> {
    app.get("/server-groups").await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn a_group_is_created_with_its_servers(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let web = create!(Server::factory() { name: "web-1" }).await?;
    let db = create!(Server::factory() { name: "db-1" }).await?;
    let other = create!(Server::factory() { name: "essai-1" }).await?;

    app.post("/server-groups")
        .acting_as(&user)
        .form([
            ("name", "Production".to_owned()),
            ("servers[]", web.id.to_string()),
            ("servers[]", db.id.to_string()),
        ])
        .await
        .assert_redirect_to_route(server_groups::index, ())
        .assert_session_has("status", "Groupe « Production » créé.");

    let group = ServerGroup::query().sole().await?;
    assert_eq!(group.name, "Production");
    assert_eq!(group_of(&web).await?, Some(group.id));
    assert_eq!(group_of(&db).await?, Some(group.id));
    assert_eq!(group_of(&other).await?, None);

    app.get("/server-groups")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_text_in_order(&["Production", "db-1, web-1", "2 serveurs"]);

    Ok(())
}

#[laravel::test]
async fn a_group_needs_a_name_of_its_own(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    create!(ServerGroup::factory() { name: "Production" }).await?;

    app.post("/server-groups")
        .acting_as(&user)
        .form([("name", "")])
        .await
        .assert_invalid_messages(&[("name", "Donne un nom à ce groupe.")]);
    app.post("/server-groups")
        .acting_as(&user)
        .form([("name", "Production")])
        .await
        .assert_invalid_messages(&[("name", "Un groupe porte déjà ce nom.")]);

    app.assert_database_count("server_groups", 1).await;

    Ok(())
}

#[laravel::test]
async fn editing_a_group_moves_servers_in_and_out(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let group = create!(ServerGroup::factory() { name: "Production" }).await?;
    let other = create!(ServerGroup::factory() { name: "Essais" }).await?;
    let leaving = create!(Server::factory() { server_group_id: group.id }).await?;
    let joining = create!(Server::factory() { server_group_id: other.id }).await?;
    let untouched = create!(Server::factory() { server_group_id: other.id }).await?;

    let page = app
        .get(format!("/server-groups/{}/edit", group.id))
        .acting_as(&user)
        .await;
    page.assert_ok()
        .assert_see_html(&format!(
            r#"value="{}" class="checkbox outline-none" checked>"#,
            leaving.id
        ))
        .assert_see("quittera Essais");
    assert_eq!(page.text().matches(" checked>").count(), 1);

    app.put(format!("/server-groups/{}", group.id))
        .acting_as(&user)
        .form([("name", "Production".to_owned()), ("servers[]", joining.id.to_string())])
        .await
        .assert_redirect_to_route(server_groups::index, ());

    assert_eq!(group_of(&leaving).await?, None);
    assert_eq!(group_of(&joining).await?, Some(group.id));
    assert_eq!(group_of(&untouched).await?, Some(other.id));

    Ok(())
}

#[laravel::test]
async fn a_group_can_be_emptied(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let group = ServerGroup::factory().create().await?;
    let server = create!(Server::factory() { server_group_id: group.id }).await?;

    app.put(format!("/server-groups/{}", group.id))
        .acting_as(&user)
        .form([("name", "Clients")])
        .await
        .assert_redirect_to_route(server_groups::index, ());

    assert_eq!(group_of(&server).await?, None);

    Ok(())
}

#[laravel::test]
async fn deleting_a_group_keeps_its_servers(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let group = ServerGroup::factory().create().await?;
    let server = create!(Server::factory() { server_group_id: group.id }).await?;

    app.delete(format!("/server-groups/{}", group.id))
        .acting_as(&user)
        .await
        .assert_redirect_to_route(server_groups::index, ());

    app.assert_database_count("server_groups", 0).await;
    assert_eq!(group_of(&server).await?, None);

    Ok(())
}

#[laravel::test]
async fn the_group_is_chosen_with_the_server(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.get("/servers/create")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see_html(r#"name="server_group_id""#);

    let group = create!(ServerGroup::factory() { name: "Production" }).await?;

    app.get("/servers/create")
        .acting_as(&user)
        .await
        .assert_see_html(&format!(r#"<option value="{}">Production</option>"#, group.id));

    let id = group.id.to_string();
    app.post("/servers")
        .acting_as(&user)
        .form([
            ("name", "web-1"),
            ("host", "203.0.113.10"),
            ("port", "22"),
            ("username", "root"),
            ("server_group_id", id.as_str()),
        ])
        .await;
    assert_eq!(Server::query().sole().await?.server_group_id, Some(group.id));

    app.post("/servers")
        .acting_as(&user)
        .form([
            ("name", "web-2"),
            ("host", "203.0.113.11"),
            ("port", "22"),
            ("username", "root"),
            ("server_group_id", "999"),
        ])
        .await
        .assert_invalid_messages(&[("server_group_id", "Ce groupe n'existe plus.")]);

    Ok(())
}

#[laravel::test]
async fn servers_are_listed_under_their_group(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let production = create!(ServerGroup::factory() { name: "Production" }).await?;
    let clients = create!(ServerGroup::factory() { name: "Clients" }).await?;
    create!(ServerGroup::factory() { name: "Vide" }).await?;
    create!(Server::factory() { name: "a-part" }).await?;
    create!(Server::factory() { name: "b-prod", server_group_id: production.id }).await?;
    create!(Server::factory() { name: "c-client", server_group_id: clients.id }).await?;
    let sorted = ["Clients", "c-client", "Production", "b-prod", "Sans groupe", "a-part"];

    for path in ["/", "/fleet"] {
        let page = app.get(path).acting_as(&user).await;
        let page = page.assert_ok().text();
        let (sidebar, content) = page.split_once("</aside>").expect("the sidebar comes first");

        for part in [sidebar, content] {
            let mut rest = part;
            for text in sorted {
                rest = rest
                    .split_once(&format!(">{text}<"))
                    .unwrap_or_else(|| panic!("{text} is missing or misplaced on {path}"))
                    .1;
            }
            assert!(!part.contains(">Vide<"));
        }
    }

    Ok(())
}

#[laravel::test]
async fn without_groups_the_lists_have_no_headings(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    Server::factory().create().await?;

    for path in ["/", "/fleet"] {
        app.get(path)
            .acting_as(&user)
            .await
            .assert_ok()
            .assert_dont_see("Sans groupe");
    }

    Ok(())
}

#[laravel::test]
async fn the_alerts_of_a_whole_group_are_silenced_then_resumed(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let group = create!(ServerGroup::factory() { name: "Production" }).await?;
    let first = create!(Server::factory() { server_group_id: group.id }).await?;
    let second = create!(Server::factory() { server_group_id: group.id }).await?;
    let outside = Server::factory().create().await?;
    let page = format!("/server-groups/{}/edit", group.id);
    let maintenance = format!("/server-groups/{}/maintenance", group.id);

    app.post(&maintenance)
        .from(&page)
        .acting_as(&user)
        .form([("hours", "4")])
        .await
        .assert_redirect_back()
        .assert_session_has(
            "status",
            "Alertes du groupe « Production » suspendues pendant 4 heures.",
        );

    for (server, is_silenced) in [(&first, true), (&second, true), (&outside, false)] {
        assert_eq!(Server::find_or_fail(server.id).await?.is_in_maintenance(), is_silenced);
    }
    app.get(&page)
        .acting_as(&user)
        .await
        .assert_see("Alertes suspendues sur 2 serveurs du groupe, sur 2.");

    app.post(&maintenance)
        .acting_as(&user)
        .form([("hours", "5")])
        .await
        .assert_invalid(&["hours"]);
    app.delete(&maintenance).acting_as(&user).await;
    assert!(!Server::find_or_fail(first.id).await?.is_in_maintenance());

    Ok(())
}

#[laravel::test]
async fn deleting_a_group_deletes_its_rules_and_closes_their_problems(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let group = ServerGroup::factory().create().await?;
    let server = create!(Server::factory() { server_group_id: group.id }).await?;
    let rule = create!(AlertRule::factory() { scope: Scope::group(group.id) }).await?;
    let mut problem = create!(Problem::factory() { server: &server, alert_rule_id: rule.id }).await?;

    app.delete(format!("/server-groups/{}", group.id))
        .acting_as(&user)
        .await;

    assert!(AlertRule::find(rule.id).await?.is_none());
    problem.refresh().await?;
    assert_eq!(problem.state, ProblemState::Resolved);

    Ok(())
}
