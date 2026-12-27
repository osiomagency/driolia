use laravel::model::create;
use laravel::testing::prelude::*;

use app::http::handlers::alert_rules;
use app::models::{AlertOperator, AlertRule, CustomMetric, Problem, ProblemState, Server, ServerGroup, Severity, User};
use app::support::scope::Scope;

/// What the form sends when every field is right and the rule stays on.
fn form(name: &str) -> Vec<(&str, &str)> {
    vec![
        ("name", name),
        ("metric", "cpu.usage"),
        ("operator", "above"),
        ("threshold", "50"),
        ("for_minutes", "0"),
        ("severity", "warning"),
        ("scope", "all"),
        ("is_enabled", "1"),
    ]
}

fn with<'a>(form: Vec<(&'a str, &'a str)>, field: &str, value: &'a str) -> Vec<(&'a str, &'a str)> {
    form.into_iter()
        .map(|(name, current)| (name, if name == field { value } else { current }))
        .collect()
}

#[laravel::test]
async fn guests_cannot_see_the_rules(app: Application) -> laravel::Result<()> {
    app.get("/alert-rules").await.assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn a_new_panel_already_watches_the_essentials(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.get("/alert-rules")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_in_order(&["Serveur injoignable", "Serveur joignable : non pendant 3 min"])
        .assert_see_in_order(&["Disque plein", "Espace disque utilisé au-dessus de 90 %"])
        .assert_see("Certificat bientôt expiré");

    Ok(())
}

#[laravel::test]
async fn a_rule_can_be_added_for_one_server(app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let scope = format!("server:{}", server.id);
    let user = User::factory().create().await?;
    let form = with(form("Base trop chargée"), "threshold", "62,5");
    let form = with(with(form, "for_minutes", "10"), "scope", &scope);

    app.post("/alert-rules")
        .acting_as(&user)
        .form(with(form, "severity", "critical"))
        .await
        .assert_redirect_to_route(alert_rules::index, ())
        .assert_session_has("status", "Règle « Base trop chargée » ajoutée.");

    let rule = AlertRule::query()
        .filter(AlertRule::name.eq("Base trop chargée"))
        .sole()
        .await?;
    assert_eq!(
        (
            rule.scope,
            rule.operator,
            rule.threshold,
            rule.for_minutes,
            rule.severity,
            rule.is_enabled
        ),
        (
            Scope::server(server.id),
            AlertOperator::Above,
            62.5,
            10,
            Severity::Critical,
            true
        ),
    );

    Ok(())
}

#[laravel::test]
async fn wrong_values_are_explained(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let cases = [
        ("name", "", "Donne un nom à cette règle."),
        ("metric", "cpu.nope", "Choisis une métrique dans la liste."),
        ("metric", "", "Choisis une métrique dans la liste."),
        ("operator", "equal", "Choisis « au-dessus de » ou « en dessous de »."),
        ("threshold", "beaucoup", "Le seuil doit être un nombre."),
        ("threshold", "inf", "Le seuil doit être un nombre."),
        ("threshold", "", "Le seuil doit être un nombre."),
        (
            "for_minutes",
            "1441",
            "La durée doit être comprise entre 0 et 1440 minutes.",
        ),
        (
            "for_minutes",
            "",
            "La durée doit être comprise entre 0 et 1440 minutes.",
        ),
        ("severity", "grave", "Choisis une gravité."),
        ("scope", "server:999999999", "Ce serveur ou ce groupe n'existe plus."),
        ("scope", "group:999999999", "Ce serveur ou ce groupe n'existe plus."),
        ("scope", "", "Choisis à quoi la règle s'applique."),
    ];

    for (field, value, message) in cases {
        app.post("/alert-rules")
            .acting_as(&user)
            .form(with(form("X"), field, value))
            .await
            .assert_invalid_messages(&[(field, message)]);
    }

    assert_eq!(AlertRule::query().filter(AlertRule::name.eq("X")).count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn the_form_comes_back_as_it_was_typed(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let mut form = with(with(form("Ma règle"), "threshold", "beaucoup"), "severity", "critical");
    form.retain(|(name, _)| *name != "is_enabled");

    app.post("/alert-rules")
        .from("/alert-rules/create")
        .acting_as(&user)
        .form(form)
        .follow_redirects()
        .await
        .assert_see("Le seuil doit être un nombre.")
        .assert_see_html("value=\"Ma règle\"")
        .assert_see_html("<option value=\"critical\" selected>")
        .assert_dont_see_html("class=\"checkbox\" checked");

    Ok(())
}

#[laravel::test]
async fn the_form_offers_the_custom_metrics_and_the_asked_server(app: Application) -> laravel::Result<()> {
    let metric = create!(CustomMetric::factory() { name: "Commandes du jour" }).await?;
    let server = Server::factory().create().await?;
    let user = User::factory().create().await?;

    app.get(format!("/alert-rules/create?server={}", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html(&format!("value=\"{}\"", metric.metric_key()))
        .assert_see("Commandes du jour (nombre)")
        .assert_see_html(&format!("name=\"scope\" value=\"server:{}\"", server.id));

    Ok(())
}

#[laravel::test]
async fn the_form_opens_with_the_current_values(app: Application) -> laravel::Result<()> {
    let rule = create!(AlertRule::factory() { name: "Nom actuel" }).await?;
    let user = User::factory().create().await?;

    app.get(format!("/alert-rules/{}/edit", rule.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html("value=\"Nom actuel\"")
        .assert_see_html("value=\"50\"")
        .assert_see_html("class=\"checkbox\" checked");

    Ok(())
}

#[laravel::test]
async fn disabling_a_rule_closes_its_problems(app: Application) -> laravel::Result<()> {
    let mut rule = AlertRule::factory().create().await?;
    let server = Server::factory().create().await?;
    let mut open = create!(Problem::factory() { alert_rule: &rule, server: &server }).await?;
    let pending = create!(Problem::factory() {
        alert_rule: &rule,
        server: &server,
        metric_key: "cpu.other",
        state: ProblemState::Pending,
    })
    .await?;
    let mut other = create!(Problem::factory() { server: &server }).await?;
    let user = User::factory().create().await?;
    let mut form = form("Processeur chargé");
    form.retain(|(name, _)| *name != "is_enabled");

    app.put(format!("/alert-rules/{}", rule.id))
        .acting_as(&user)
        .form(form)
        .await
        .assert_redirect_to_route(alert_rules::index, ())
        .assert_session_has("status", "Règle « Processeur chargé » enregistrée.");

    rule.refresh().await?;
    open.refresh().await?;
    other.refresh().await?;
    assert!(!rule.is_enabled);
    assert_eq!(open.state, ProblemState::Resolved);
    assert!(open.resolved_at.is_some());
    assert_eq!(other.state, ProblemState::Open);
    app.assert_model_missing(&pending).await;

    Ok(())
}

#[laravel::test]
async fn deleting_a_rule_keeps_the_history_of_its_problems(app: Application) -> laravel::Result<()> {
    let rule = AlertRule::factory().create().await?;
    let server = Server::factory().create().await?;
    let mut problem = create!(Problem::factory() { alert_rule: &rule, server: &server }).await?;
    let user = User::factory().create().await?;

    app.delete(format!("/alert-rules/{}", rule.id))
        .acting_as(&user)
        .await
        .assert_redirect_to_route(alert_rules::index, ())
        .assert_session_has("status", "Règle « Processeur chargé » supprimée.");

    app.assert_model_missing(&rule).await;
    problem.refresh().await?;
    assert_eq!(
        (problem.state, problem.name.as_str()),
        (ProblemState::Resolved, "Processeur chargé"),
    );

    Ok(())
}

#[laravel::test]
async fn a_rule_can_be_added_for_a_group(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let group = create!(ServerGroup::factory() { name: "Production" }).await?;
    let scope = format!("group:{}", group.id);

    app.post("/alert-rules")
        .acting_as(&user)
        .form(with(form("Seuil strict"), "scope", &scope))
        .await
        .assert_redirect_to_route(alert_rules::index, ());

    let rule = AlertRule::query()
        .filter(AlertRule::name.eq("Seuil strict"))
        .sole()
        .await?;
    assert_eq!(rule.scope, Scope::group(group.id));
    app.get("/alert-rules")
        .acting_as(&user)
        .await
        .assert_see_in_order(&["Seuil strict", "Groupe Production"]);
    app.get(format!("/alert-rules/{}/edit", rule.id))
        .acting_as(&user)
        .await
        .assert_see_html(&format!(r#"<input type="hidden" name="scope" value="{scope}""#))
        .assert_see("Production");

    Ok(())
}
