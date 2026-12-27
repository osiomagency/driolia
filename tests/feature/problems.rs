use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{Monitor, Problem, Server, Severity, User};

#[laravel::test]
async fn guests_cannot_see_the_problems(app: Application) -> laravel::Result<()> {
    app.get("/problems").await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn open_and_resolved_problems_are_listed_apart(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    create!(Problem::factory() { server: &server, name: "Mémoire saturée" }).await?;
    create!(Problem::factory().resolved() { server: &server, name: "Disque plein" }).await?;
    let user = User::factory().create().await?;

    app.get("/problems")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Mémoire saturée")
        .assert_see("depuis 5 min")
        .assert_dont_see("Disque plein");
    app.get("/problems?state=resolved")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Disque plein")
        .assert_see("a duré 5 min")
        .assert_dont_see("Mémoire saturée");

    Ok(())
}

#[laravel::test]
async fn the_most_serious_problems_come_first(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let monitor = Monitor::factory().create().await?;

    for (name, severity) in [
        ("Mise à jour", Severity::Info),
        ("Mémoire saturée", Severity::Warning),
        ("Disque plein", Severity::Critical),
    ] {
        create!(Problem::factory() { server: &server, name, severity }).await?;
    }
    create!(Problem::factory() { monitor: &monitor, name: "Sonde muette", severity: Severity::Critical }).await?;
    let user = User::factory().create().await?;

    app.get("/problems")
        .acting_as(&user)
        .await
        .assert_see_in_order(&["Disque plein", "Sonde muette", "Mémoire saturée", "Mise à jour"])
        .assert_see_html(&format!("/monitors/{}\"", monitor.id));

    Ok(())
}

#[laravel::test]
async fn problems_can_be_narrowed_to_one_server(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let other = Server::factory().create().await?;
    create!(Problem::factory() { server: &server, name: "Mémoire saturée" }).await?;
    create!(Problem::factory() { server: &other, name: "Disque plein" }).await?;
    let user = User::factory().create().await?;

    app.get(format!("/problems?server={}", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Mémoire saturée")
        .assert_dont_see("Disque plein")
        .assert_see_html(&format!("?state=resolved&amp;server=server:{}", server.id));

    Ok(())
}

#[laravel::test]
async fn taking_charge_records_who_and_the_note(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let mut problem = create!(Problem::factory() { server: &server }).await?;
    let user = create!(User::factory() { name: "Noa" }).await?;

    app.put(format!("/problems/{}", problem.id))
        .from("/problems")
        .acting_as(&user)
        .form([("note", "Je relance <b>nginx</b>")])
        .await
        .assert_redirect_to("/problems")
        .assert_session_has("status", "« Processeur chargé » est pris en charge.");

    problem.refresh().await?;
    assert_eq!(problem.acknowledged_by, Some(user.id));
    app.get("/problems")
        .acting_as(&user)
        .await
        .assert_see("Pris en charge par Noa")
        .assert_see("Je relance <b>nginx</b>")
        .assert_dont_see_html("<b>nginx</b>");

    Ok(())
}

#[laravel::test]
async fn updating_the_note_keeps_the_first_time_it_was_taken(app: Application) -> laravel::Result<()> {
    app.freeze_time();
    let taken_at = laravel::now().timestamp();
    let server = Server::factory().create().await?;
    let mut problem = create!(Problem::factory() { server: &server, acknowledged_at: taken_at }).await?;
    let user = User::factory().create().await?;
    app.travel(1.hour());

    app.put(format!("/problems/{}", problem.id))
        .acting_as(&user)
        .form([("note", "Réglé demain")])
        .await
        .assert_redirect();

    problem.refresh().await?;
    assert_eq!(
        (
            problem.acknowledged_at.map(|at| at.as_second()),
            problem.note.as_deref()
        ),
        (Some(taken_at.as_second()), Some("Réglé demain")),
    );

    Ok(())
}

#[laravel::test]
async fn a_note_that_is_too_long_is_refused(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let mut problem = create!(Problem::factory() { server: &server }).await?;
    let user = User::factory().create().await?;

    app.put(format!("/problems/{}", problem.id))
        .from("/problems")
        .acting_as(&user)
        .form([("note", "a".repeat(1001))])
        .follow_redirects()
        .await
        .assert_see("La note ne peut pas dépasser 1000 caractères.");

    problem.refresh().await?;
    assert!(problem.acknowledged_at.is_none());

    Ok(())
}

#[laravel::test]
async fn the_page_says_when_nothing_is_wrong(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.get("/problems")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Aucun problème en cours.");

    Ok(())
}

#[laravel::test]
async fn long_lists_are_split_into_pages(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    Problem::factory()
        .for_(Problem::server, &server)
        .count(51)
        .create()
        .await?;
    let user = User::factory().create().await?;

    app.get(format!("/problems?server={}", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Page 1 sur 2")
        .assert_see("Suivante")
        .assert_see_html(&format!("server={}&amp;page=2", server.id));

    Ok(())
}
