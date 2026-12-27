//! What the permissions of a role open, on every route of the panel and of the API.

use std::collections::BTreeSet;

use laravel::auth::PersonalAccessToken;
use laravel::model::{create, update};
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};
use serde_json::json;

use app::http::middleware::{ROUTES, Requirement, route_name};
use app::models::{
    AlertRule, CommandLog, CustomMetric, Monitor, NotificationChannel, Permission, Problem, Role, ScheduledCommand,
    Server, ServerGroup, User,
};
use app::services::panel_access;
use app::support::rights::Rights;
use app::support::scope::Scope;
use app::testing::fake_ssh;

/// The only routes that an account may use without any session, or before it is one.
const PUBLIC_ROUTES: [&str; 26] = [
    "sessions::create",
    "sessions::store",
    "registrations::create",
    "registrations::store",
    "passwords::create",
    "passwords::store",
    "passwords::edit",
    "passwords::update",
    "two_factor_challenges::create",
    "two_factor_challenges::store",
    "passkey_session_challenges::store",
    "passkey_sessions::store",
    "recovery_sessions::create",
    "recovery_sessions::store",
    "social_logins::redirect",
    "social_logins::callback",
    "connect::show",
    "connect::store",
    // Those of the agents, which have a key of their own.
    "agent::agent_installs::show",
    "agent::agent_installs::store",
    "agent::agent_sessions::show",
    "agent::agent_sessions::store",
    "agent::agent_jobs::index",
    "agent::agent_jobs::update",
    "agent::agent_reports::store",
    "agent::agent_releases::store",
];

/// What an account may send whatever its role: about itself, or to read a server again.
const OPEN_CHANGES: [&str; 32] = [
    "dashboards::store",
    "dashboards::update",
    "dashboards::destroy",
    "dashboard_copies::store",
    "dashboard_layouts::update",
    "dashboard_scopes::update",
    "dashboard_panel_scopes::update",
    "dashboard_panels::store",
    "dashboard_panels::update",
    "dashboard_panels::destroy",
    "dashboard_panel_copies::store",
    "dashboard_panel_previews::store",
    "server_checks::store",
    "server_inventories::store",
    "accounts::update",
    "account_devices::destroy",
    "account_passwords::update",
    "account_sign_ins::update",
    "account_passkey_challenges::store",
    "account_passkeys::store",
    "account_passkeys::update",
    "account_passkeys::destroy",
    "confirmations::store",
    "confirmation_challenges::store",
    "passkey_confirmations::store",
    "two_factor::store",
    "two_factor::update",
    "two_factor::destroy",
    "two_factor_recovery_codes::store",
    "api_tokens::store",
    "api_tokens::destroy",
    "sessions::destroy",
];

struct Route {
    method: String,
    uri: String,
    name: String,
    is_signed_in: bool,
    is_authorized: bool,
}

/// Every route that ends in a handler of the panel.
fn routes(app: &Application) -> Vec<Route> {
    app.routes()
        .iter()
        .filter(|route| route.handler.contains("::http::handlers::"))
        .map(|route| {
            let has = |name: &str| {
                route
                    .middleware
                    .iter()
                    .any(|middleware| middleware.rsplit("::").next() == Some(name))
            };

            Route {
                method: route.methods[0].clone(),
                uri: route.uri.clone(),
                name: route_name(&route.handler).to_owned(),
                is_signed_in: has("Authenticate"),
                is_authorized: has("authorize"),
            }
        })
        .collect()
}

fn requirement(route: &str) -> Option<Requirement> {
    ROUTES
        .iter()
        .find(|(name, _)| *name == route)
        .map(|(_, requirement)| *requirement)
}

fn request(app: &Application, method: &str, path: &str) -> TestRequest {
    match method {
        "GET" => app.get(path),
        "POST" => app.post(path),
        "PUT" => app.put(path),
        "PATCH" => app.patch(path),
        "DELETE" => app.delete(path),
        _ => panic!("{method} {path} is not tested"),
    }
}

/// The routes of the API get a token that opens everything: only the role may refuse.
async fn call(app: &Application, user: &User, route: &Route, path: &str) -> TestResponse {
    let request = request(app, &route.method, path).acting_as(user);

    if route.name.starts_with("api::") {
        request.with_scopes(["state", "full"]).await
    } else {
        request.await
    }
}

async fn account(permissions: &[Permission]) -> laravel::Result<User> {
    let role = Role::factory().allowing(permissions).create().await?;

    User::factory().with_role(&role).create().await
}

/// An id that no record has: they keep counting from one test to the next.
const NOBODY: i64 = 999_999_999;

/// One record of each kind, by the parameter that names it in the routes.
async fn records() -> laravel::Result<Vec<(&'static str, i64)>> {
    let group = ServerGroup::factory().create().await?;
    let server = create!(Server::factory() { server_group_id: group.id }).await?;
    let monitor = create!(Monitor::factory() { server_id: server.id }).await?;
    let problem = create!(Problem::factory() { server: &server }).await?;
    let scheduled = create!(ScheduledCommand::factory() { scope: Scope::server(server.id) }).await?;
    let metric = create!(CustomMetric::factory() { scope: Scope::server(server.id) }).await?;
    let channel = NotificationChannel::factory().create().await?;
    create!(CommandLog::factory() { server: &server }).await?;

    Ok(vec![
        ("server_group", group.id),
        ("server", server.id),
        ("monitor", monitor.id),
        ("problem", problem.id),
        ("scheduled_command", scheduled.id),
        ("custom_metric", metric.id),
        ("channel", channel.id),
        // The panel comes with rules and roles.
        ("alert_rule", AlertRule::query().first_or_fail().await?.id),
        ("role", Role::query().first_or_fail().await?.id),
    ])
}

/// The uri with the ids of these records, or one that does not exist for the others.
fn path_of(uri: &str, ids: &[(&str, i64)]) -> String {
    uri.split('/')
        .map(
            |part| match part.strip_prefix('{').and_then(|part| part.strip_suffix('}')) {
                Some(parameter) => ids
                    .iter()
                    .find(|(name, _)| *name == parameter)
                    .map_or(NOBODY, |(_, id)| *id)
                    .to_string(),
                None => part.to_owned(),
            },
        )
        .collect::<Vec<_>>()
        .join("/")
}

#[laravel::test]
async fn every_route_says_what_it_asks_of_the_role(app: Application) -> laravel::Result<()> {
    let routes = routes(&app);
    let names: BTreeSet<&str> = routes.iter().map(|route| route.name.as_str()).collect();

    for route in &routes {
        assert_eq!(
            route.is_signed_in,
            !PUBLIC_ROUTES.contains(&route.name.as_str()),
            "{} {} is public, or no longer is",
            route.method,
            route.uri
        );
        assert_eq!(
            route.is_signed_in, route.is_authorized,
            "{} {}",
            route.method, route.uri
        );

        if route.is_signed_in {
            assert!(
                requirement(&route.name).is_some(),
                "{} {} is missing in ROUTES: only administrators can use it",
                route.method,
                route.uri
            );
        }
    }

    for (name, _) in ROUTES {
        assert!(names.contains(name), "{name} is in ROUTES but not a route any more");
    }

    Ok(())
}

#[laravel::test]
async fn a_role_without_permission_is_refused_everything_that_changes_something(
    app: Application,
) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let mut ids = records().await?;
    let user = account(&[]).await?;
    ids.push(("user", user.id));
    let mut refused = 0;

    for route in routes(&app).iter().filter(|route| route.is_signed_in) {
        let is_open = matches!(requirement(&route.name), Some(Requirement::Open));
        let is_change = route.method != "GET";

        if is_change {
            assert_eq!(is_open, OPEN_CHANGES.contains(&route.name.as_str()), "{}", route.name);
        }

        if is_open {
            continue;
        }

        let response = call(&app, &user, route, &path_of(&route.uri, &ids)).await;
        assert_eq!(response.status(), 403, "{} {}", route.method, route.uri);
        let reason = match requirement(&route.name) {
            Some(Requirement::AdminOnly) => "réservée aux administrateurs",
            _ => "Il manque une permission",
        };
        assert!(
            response.text().contains(reason),
            "{} {} should say what is missing",
            route.method,
            route.uri
        );
        refused += 1;
    }

    assert!(refused > 70, "{refused}");
    ssh.assert_nothing_ran();
    assert_eq!(Server::query().count().await?, 1);
    assert_eq!(User::query().count().await?, 2);

    Ok(())
}

#[laravel::test]
async fn each_permission_opens_its_routes_and_nothing_else(app: Application) -> laravel::Result<()> {
    fake_ssh(&app);

    for permission in Permission::all() {
        // A route may delete what the next one needs.
        let user = account(&[permission]).await?;

        for route in routes(&app).iter().filter(|route| route.is_signed_in) {
            let is_allowed = match requirement(&route.name).unwrap() {
                Requirement::Open => continue,
                Requirement::Needs(needed) => needed == permission,
                Requirement::NeedsAny(needed) => needed.contains(&permission),
                Requirement::AdminOnly => false,
            };
            // With an id that does not exist, an open route answers 404 and changes nothing.
            let path = path_of(&route.uri, &[]);
            let status = call(&app, &user, route, &path).await.status();

            assert_eq!(
                status != 403,
                is_allowed,
                "{} on {} {} gives {status}",
                permission.as_str(),
                route.method,
                route.uri
            );
        }
    }

    Ok(())
}

/// The case the specification gives, in the pages and in the API, on the groups of the role only.
#[laravel::test]
async fn a_role_that_restarts_services_has_neither_the_terminal_nor_the_settings(
    app: Application,
) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let admin = User::factory().create().await?;
    let group = create!(ServerGroup::factory() { name: "Clients" }).await?;
    let inside = create!(Server::factory() { name: "dedans", server_group_id: group.id }).await?;
    let outside = create!(Server::factory() { name: "dehors" }).await?;

    app.post("/roles")
        .acting_as(&admin)
        .form([
            ("name", "Exploitation"),
            ("reach", "groups"),
            ("groups[]", &group.id.to_string()),
            ("permissions[]", "control_services"),
            ("permissions[]", "read_logs"),
        ])
        .await
        .assert_redirect_to("/roles")
        .assert_session_has("status", "Rôle « Exploitation » créé.");
    let role = Role::first_where(Role::name.eq("Exploitation")).await?.unwrap();
    let user = User::factory().with_role(&role).create().await?;
    let restart = [("unit", "nginx.service"), ("action", "restart")];

    app.post(format!("/servers/{}/services", inside.id))
        .acting_as(&user)
        .form(restart)
        .await
        .assert_ok();
    assert!(ssh.commands().iter().any(|command| command.contains("nginx.service")));
    let ran = ssh.commands().len();

    app.post(format!("/servers/{}/services", outside.id))
        .acting_as(&user)
        .form(restart)
        .await
        .assert_not_found();
    app.post(format!("/servers/{}/commands", inside.id))
        .acting_as(&user)
        .form([("command", "id")])
        .await
        .assert_forbidden()
        .assert_see("Utiliser le terminal et la commande groupée");
    app.put(format!("/servers/{}", inside.id))
        .acting_as(&user)
        .form([("name", "pris"), ("port", "22"), ("username", "root")])
        .await
        .assert_forbidden();
    app.get("/fleet").acting_as(&user).await.assert_forbidden();

    for tab in ["terminal", "settings", "history", "security", "firewall", "ssh_access"] {
        app.get(format!("/servers/{}?tab={tab}", inside.id))
            .acting_as(&user)
            .await
            .assert_ok()
            .assert_view_has("tab", "overview")
            .assert_see("Il manque une permission à ton rôle");
    }

    app.get("/")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("dedans")
        .assert_dont_see("dehors")
        .assert_dont_see("Ajouter un serveur")
        .assert_dont_see("Commande groupée");

    let token = PersonalAccessToken::create(&user, "Script")
        .scopes(["state", "full"])
        .await?;
    let token = token.plain_text();
    let api = |path: String| app.get(format!("/api/v1{path}")).token(token);

    api("/servers".into())
        .await
        .assert_ok()
        .assert_see("dedans")
        .assert_dont_see("dehors");
    api(format!("/servers/{}", outside.id)).await.assert_not_found();
    api(format!("/servers/{}/services/logs?unit=nginx.service", inside.id))
        .await
        .assert_ok();
    api(format!("/servers/{}/services/logs?unit=nginx.service", outside.id))
        .await
        .assert_not_found();

    for path in [
        "/commands",
        "/scheduled-commands",
        "/alert-rules",
        "/channels",
        "/users",
    ] {
        api(path.into()).await.assert_forbidden();
    }

    api("/me".into()).await.assert_ok().assert_json(json!({
        "role": "custom",
        "role_name": "Exploitation",
        "permissions": ["control_services", "read_logs"],
        "server_group_ids": [group.id],
    }));
    assert_eq!(ssh.commands().len(), ran + 1, "only the logs were read since");

    Ok(())
}

#[laravel::test]
async fn a_token_follows_the_role_of_its_account_at_once(app: Application) -> laravel::Result<()> {
    let mut user = User::factory().create().await?;
    let role = Role::factory()
        .allowing(&[Permission::ReadCommandHistory])
        .create()
        .await?;
    let token = PersonalAccessToken::create(&user, "Script")
        .scopes(["state", "full"])
        .await?;
    let token = token.plain_text();

    app.get("/api/v1/users").token(token).await.assert_ok();

    update!(user { role_id: role.id }).await?;
    app.get("/api/v1/users").token(token).await.assert_forbidden();
    app.get("/api/v1/commands").token(token).await.assert_ok();

    update!(user { role_id: Role::VIEWER }).await?;
    app.get("/api/v1/commands").token(token).await.assert_forbidden();
    app.get("/api/v1/servers").token(token).await.assert_ok();

    Ok(())
}

#[laravel::test]
async fn the_pages_only_show_what_the_role_can_use(app: Application) -> laravel::Result<()> {
    let server = create!(Server::factory() { name: "web-1" }).await?;
    let monitor = Monitor::factory().create().await?;
    create!(Problem::factory() { server: &server }).await?;
    let page = format!("/servers/{}", server.id);
    let settings = format!("{page}?tab=settings");
    let monitor_page = format!("/monitors/{}", monitor.id);

    for (permission, path, text) in [
        (Permission::ManageServers, "/", "Ajouter un serveur"),
        (Permission::ManageGroups, "/", "Créer des groupes"),
        (Permission::RunCommands, "/", "Lancer une commande groupée"),
        (Permission::ScheduleCommands, "/", "Commandes programmées"),
        (Permission::ManageAlertRules, "/", "Règles d'alerte"),
        (Permission::ManageChannels, "/", "Canaux de notification"),
        (Permission::RebootServers, &page, "Redémarrer"),
        (Permission::RunCommands, &page, "tab=terminal"),
        (Permission::ReadCommandHistory, &page, "tab=history"),
        (Permission::ReadSecurity, "/", "Sécurité des serveurs"),
        (Permission::ReadSecurity, &page, "tab=security"),
        (Permission::ManageMaintenance, &settings, "Suspendre pendant"),
        (Permission::ManageServers, &settings, "Empreinte SSH du serveur"),
        (Permission::DeleteServers, &settings, "Retirer ce serveur"),
        (Permission::AcknowledgeProblems, "/problems", "Prendre en charge"),
        (Permission::ManageMonitors, &monitor_page, "Vérifier maintenant"),
        (Permission::ManageUsers, "/users", "Ajouter une personne"),
        (Permission::ManageRoles, "/roles", "Créer un rôle"),
    ] {
        let others: Vec<_> = Permission::all().filter(|other| *other != permission).collect();

        app.get(path)
            .acting_as(&account(&[permission]).await?)
            .await
            .assert_ok()
            .assert_see(text);

        let response = app.get(path).acting_as(&account(&others).await?).await;
        assert!(
            response.status() == 403 || !response.text().contains(text),
            "« {text} » is shown without {}",
            permission.as_str()
        );
    }

    Ok(())
}

#[laravel::test]
async fn nobody_gives_or_takes_more_rights_than_their_own(app: Application) -> laravel::Result<()> {
    let every: Vec<_> = Permission::all().collect();
    let admin = User::factory().create().await?;
    // Everything the panel knows today is still less than an administrator.
    let manager = account(&[Permission::ManageUsers, Permission::ManageRoles, Permission::ReadLogs]).await?;
    let strong = account(&every).await?;
    let weak = account(&[Permission::ReadLogs]).await?;
    let post = |user: &User, path: String, form: Vec<(&'static str, String)>| app.post(path).acting_as(user).form(form);

    for (actor, target) in [(&manager, &admin), (&manager, &strong), (&strong, &admin)] {
        app.post(format!("/users/{}/link", target.id))
            .acting_as(actor)
            .await
            .assert_forbidden();
        app.delete(format!("/users/{}", target.id))
            .acting_as(actor)
            .await
            .assert_forbidden();
        app.put(format!("/users/{}", target.id))
            .acting_as(actor)
            .form([("role_id", Role::VIEWER)])
            .await
            .assert_forbidden();
        app.put(format!("/users/{}", weak.id))
            .acting_as(actor)
            .form([("role_id", target.role_id)])
            .await
            .assert_invalid_messages(&[("role_id", "Tu ne peux pas donner plus de droits que les tiens.")]);
        post(
            actor,
            "/users".into(),
            vec![
                ("name", "Complice".into()),
                ("email", "complice@example.com".into()),
                ("role_id", target.role_id.to_string()),
            ],
        )
        .await
        .assert_invalid(&["role_id"]);
    }

    // Their own role, given to themselves or made larger.
    app.put(format!("/users/{}", manager.id))
        .acting_as(&manager)
        .form([("role_id", Role::VIEWER)])
        .await
        .assert_forbidden();

    for role_id in [manager.role_id, strong.role_id, Role::ADMIN, Role::VIEWER] {
        let path = format!("/roles/{role_id}");

        app.get(format!("{path}/edit"))
            .acting_as(&manager)
            .await
            .assert_forbidden();
        app.put(&path)
            .acting_as(&manager)
            .form([("name", "Pris"), ("reach", "all")])
            .await
            .assert_forbidden();
        app.delete(&path).acting_as(&manager).await.assert_forbidden();
    }

    post(
        &manager,
        "/roles".into(),
        vec![
            ("name", "Trop".into()),
            ("reach", "all".into()),
            ("permissions[]", "run_commands".into()),
        ],
    )
    .await
    .assert_invalid_messages(&[("permissions", "Tu ne peux pas donner plus de droits que les tiens.")]);
    app.delete(format!("/roles/{}", weak.role_id))
        .acting_as(&manager)
        .form([("replacement", Role::ADMIN)])
        .await
        .assert_invalid(&["replacement"]);

    // What is within their rights works.
    app.put(format!("/users/{}", weak.id))
        .acting_as(&manager)
        .form([("role_id", Role::VIEWER)])
        .await
        .assert_redirect();
    assert_eq!(User::find_or_fail(weak.id).await?.role_id, Role::VIEWER);
    assert_eq!(User::query().count().await?, 4);
    assert!(User::find_or_fail(admin.id).await?.is_admin());
    assert_eq!(Role::query().count().await?, 5);

    Ok(())
}

#[laravel::test]
async fn an_administrator_edits_and_deletes_a_role(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let group = ServerGroup::factory().create().await?;
    let user = account(&[Permission::ReadLogs]).await?;
    let path = format!("/roles/{}", user.role_id);

    app.get(format!("{path}/edit"))
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("Donne le contrôle complet du serveur.")
        .assert_see("Rôle de remplacement");

    // Limited to some groups, it loses what concerns the whole panel.
    let form = |groups: &[i64]| {
        let mut form = vec![
            ("name", "Équipe".to_owned()),
            ("reach", "groups".to_owned()),
            ("permissions[]", "manage_users".to_owned()),
            ("permissions[]", "read_logs".to_owned()),
        ];
        form.extend(groups.iter().map(|id| ("groups[]", id.to_string())));

        form
    };
    app.put(&path)
        .acting_as(&admin)
        .form(form(&[]))
        .await
        .assert_invalid_messages(&[("groups", "Choisis au moins un groupe.")]);
    app.put(&path)
        .acting_as(&admin)
        .form(form(&[group.id]))
        .await
        .assert_redirect_to("/roles");
    let rights = Rights::read(user.role_id).await?;
    assert_eq!(rights.permissions(), [Permission::ReadLogs]);
    assert!(rights.is_limited());

    app.post("/roles")
        .acting_as(&admin)
        .form([("name", "Équipe"), ("reach", "all")])
        .await
        .assert_invalid_messages(&[("name", "Un rôle porte déjà ce nom.")]);
    app.post("/roles")
        .acting_as(&admin)
        .form([("name", "Autre"), ("reach", "all"), ("permissions[]", "become_admin")])
        .await
        .assert_invalid(&["permissions"]);
    app.get("/roles")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("Équipe")
        .assert_see(&group.name);

    app.delete(&path)
        .acting_as(&admin)
        .await
        .assert_invalid_messages(&[("replacement", "Choisis le rôle que ces comptes auront à la place.")]);
    app.delete(&path)
        .acting_as(&admin)
        .form([("replacement", Role::VIEWER)])
        .await
        .assert_redirect_to("/roles")
        .assert_session_has("status", "Rôle « Équipe » supprimé.");
    assert!(Role::find(user.role_id).await?.is_none());
    assert_eq!(User::find_or_fail(user.id).await?.role_id, Role::VIEWER);

    for role_id in [Role::ADMIN, Role::VIEWER] {
        app.delete(format!("/roles/{role_id}"))
            .acting_as(&admin)
            .form([("replacement", Role::VIEWER)])
            .await
            .assert_forbidden();
    }

    Ok(())
}

#[laravel::test]
async fn an_administrator_who_can_sign_in_always_remains(_app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    User::factory().invited().create().await?;
    account(&Permission::all().collect::<Vec<_>>()).await?;

    assert!(!panel_access::has_another_administrator(&admin).await?);

    User::factory().create().await?;
    assert!(panel_access::has_another_administrator(&admin).await?);

    Ok(())
}

#[laravel::test]
async fn a_permission_the_panel_does_not_know_opens_nothing(app: Application) -> laravel::Result<()> {
    let role = create!(Role::factory() { permissions: vec!["everything".to_owned(), "read_logs".to_owned()] }).await?;
    let user = User::factory().with_role(&role).create().await?;

    assert_eq!(Rights::of(&user).await?.permissions(), [Permission::ReadLogs]);
    app.get("/users").acting_as(&user).await.assert_forbidden();

    Ok(())
}

#[laravel::test]
async fn an_account_sees_its_own_role(app: Application) -> laravel::Result<()> {
    let role = create!(Role::factory() { name: "Astreinte" }).await?;
    let user = User::factory().with_role(&role).create().await?;

    app.get("/account")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Astreinte");

    Ok(())
}
