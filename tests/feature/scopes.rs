//! What applies to several groups and servers at once.

use app::models::{AlertRule, CustomMetric, Dashboard, Problem, ScheduledCommand, Server, ServerGroup, User};
use app::support::scope::Scope;
use laravel::model::create;
use laravel::testing::prelude::*;

#[laravel::test]
async fn a_command_runs_on_every_server_that_was_ticked(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let group = ServerGroup::factory().create().await?;
    let grouped = create!(Server::factory() { name: "a", server_group_id: group.id }).await?;
    let named = create!(Server::factory() { name: "b" }).await?;
    create!(Server::factory() { name: "c" }).await?;

    app.post("/scheduled-commands")
        .acting_as(&user)
        .form([
            ("name", "Nettoyage"),
            ("command", "true"),
            ("scope", &format!("server:{},group:{}", named.id, group.id)),
            ("frequency", "daily"),
            ("time", "03:00"),
            ("weekday", "1"),
            ("month_day", "1"),
        ])
        .await
        .assert_redirect();

    let command = ScheduledCommand::query().sole().await?;
    let targets: Vec<_> = command.targets().await?.iter().map(|server| server.id).collect();
    assert_eq!(targets, [grouped.id, named.id]);

    app.get("/scheduled-commands")
        .acting_as(&user)
        .await
        .assert_see(&format!("Groupe {} et b", group.name));

    Ok(())
}

#[laravel::test]
async fn what_loses_a_server_keeps_the_others(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let gone = Server::factory().create().await?;
    let kept = Server::factory().create().await?;
    let both = Scope::parse(&format!("server:{},server:{}", gone.id, kept.id)).unwrap();

    for scope in [&both, &Scope::server(gone.id)] {
        create!(AlertRule::factory() { scope }).await?;
        create!(ScheduledCommand::factory() { scope }).await?;
        create!(CustomMetric::factory() { scope }).await?;
        create!(Dashboard::factory() { user_id: user.id, scope }).await?;
    }

    app.delete(format!("/servers/{}", gone.id))
        .acting_as(&user)
        .await
        .assert_redirect();

    // Never "every server" for a command that had only this one.
    let left = Scope::server(kept.id);
    let mut rules = AlertRule::query().get().await?;
    rules.retain(|rule| !rule.scope.is_everything());
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].scope, left);
    assert_eq!(ScheduledCommand::query().sole().await?.scope, left);
    assert_eq!(CustomMetric::query().sole().await?.scope, left);
    let dashboards = Dashboard::query().order_by(Dashboard::id).get().await?;
    assert_eq!(dashboards[0].scope, left);
    assert_eq!(dashboards[1].scope, Scope::everything());

    Ok(())
}

#[laravel::test]
async fn problems_are_filtered_by_several_servers(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let mut ids = Vec::new();

    for name in ["premier", "deuxieme", "troisieme"] {
        let server = Server::factory().create().await?;
        create!(Problem::factory() { name, server: &server }).await?;
        ids.push(server.id);
    }

    app.get(format!("/problems?server=server:{},server:{}", ids[0], ids[2]))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("premier")
        .assert_see("troisieme")
        .assert_dont_see("deuxieme");

    Ok(())
}
