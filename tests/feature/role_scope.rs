//! What a role limited to some groups of servers sees: its groups, and no trace of the rest.

use laravel::model::{create, update};
use laravel::testing::prelude::*;

use app::http::middleware::{ROUTES, Requirement, route_name};
use app::models::{
    AlertRule, CommandLog, CustomMetric, Dashboard, DashboardPanel, MetricSample, Monitor, NotificationChannel,
    PanelKind, Permission, Problem, Role, ScheduledCommand, Server, ServerGroup, User,
};
use app::support::scope::Scope;
use app::testing::fake_ssh;

/// In the name of everything the role must not see.
const HIDDEN: &str = "interdit";

/// The same records twice: those of the group of the role, and the others.
struct Records {
    group: ServerGroup,
    server: Server,
    monitor: Monitor,
    problem: Problem,
    rule: AlertRule,
    metric: CustomMetric,
    scheduled: ScheduledCommand,
}

impl Records {
    async fn create(prefix: &str) -> laravel::Result<Self> {
        let name = |kind: &str| format!("{prefix}-{kind}");
        let group = create!(ServerGroup::factory() { name: name("groupe") }).await?;
        let server = create!(Server::factory() {
            name: name("serveur"),
            server_group_id: group.id,
            host: format!("{prefix}.example.com"),
        })
        .await?;
        let monitor = create!(Monitor::factory() { name: name("sonde"), server_id: server.id }).await?;
        let problem = create!(Problem::factory() { name: name("probleme"), server: &server }).await?;
        create!(Problem::factory() { name: name("panne"), monitor: &monitor }).await?;
        create!(Problem::factory().resolved() { name: name("fini"), server: &server }).await?;
        let rule = create!(AlertRule::factory() { name: name("regle"), scope: Scope::group(group.id) }).await?;
        create!(AlertRule::factory() { name: name("exception"), scope: Scope::server(server.id) }).await?;
        let metric =
            create!(CustomMetric::factory() { name: name("metrique"), scope: Scope::server(server.id) }).await?;
        let scheduled = create!(ScheduledCommand::factory() {
            name: name("programme"),
            command: name("commande"),
            scope: Scope::group(group.id),
            last_run_at: laravel::now(),
        })
        .await?;
        create!(ScheduledCommand::factory() { name: name("nuit"), scope: Scope::server(server.id) }).await?;
        create!(CommandLog::factory() { server: &server, command: name("saisie") }).await?;
        create!(CommandLog::factory() {
            server: &server,
            command: name("nocturne"),
            scheduled_command_id: scheduled.id,
        })
        .await?;
        create!(MetricSample::factory() { server: &server }).await?;

        Ok(Self {
            group,
            server,
            monitor,
            problem,
            rule,
            metric,
            scheduled,
        })
    }

    /// The uri of a route, with the ids of these records.
    fn path_of(&self, uri: &str) -> String {
        [
            ("{server}", self.server.id),
            ("{server_group}", self.group.id),
            ("{monitor}", self.monitor.id),
            ("{problem}", self.problem.id),
            ("{alert_rule}", self.rule.id),
            ("{custom_metric}", self.metric.id),
            ("{scheduled_command}", self.scheduled.id),
        ]
        .into_iter()
        .fold(uri.to_owned(), |path, (parameter, id)| {
            path.replace(parameter, &id.to_string())
        })
    }
}

/// What belongs to no group, or to the whole panel.
async fn everything_else() -> laravel::Result<()> {
    let name = |kind: &str| format!("{HIDDEN}-{kind}");
    let server = create!(Server::factory() { name: name("sans-groupe") }).await?;
    let monitor = create!(Monitor::factory() { name: name("sonde-libre") }).await?;
    create!(Problem::factory() { name: name("probleme-libre"), server: &server }).await?;
    create!(Problem::factory() { name: name("panne-libre"), monitor: &monitor }).await?;
    create!(AlertRule::factory() { name: name("regle-generale") }).await?;
    create!(ScheduledCommand::factory() { name: name("programme-general") }).await?;
    create!(CommandLog::factory() { server: &server, command: name("saisie-libre") }).await?;
    create!(NotificationChannel::factory() { name: name("canal") }).await?;
    create!(MetricSample::factory() { server: &server }).await?;

    Ok(())
}

fn joined(ids: Vec<i64>) -> String {
    ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
}

/// Allowed to do everything that a limited role can, on the group of these records.
async fn account_for(records: &Records) -> laravel::Result<User> {
    let every: Vec<_> = Permission::all().collect();
    let role = Role::factory().allowing(&every).limited().create().await?;
    role.server_groups().attach(&records.group).await?;

    User::factory().with_role(&role).create().await
}

#[laravel::test]
async fn nothing_shows_what_is_out_of_the_groups_of_the_role(app: Application) -> laravel::Result<()> {
    fake_ssh(&app);
    let inside = Records::create("permis").await?;
    Records::create(HIDDEN).await?;
    everything_else().await?;
    let user = account_for(&inside).await?;
    // A log from a time when the scheduled command still ran everywhere.
    let elsewhere = Server::first_where(Server::name.eq("interdit-serveur")).await?.unwrap();
    create!(CommandLog::factory() {
        server: &elsewhere,
        output: "interdit-sortie",
        scheduled_command_id: inside.scheduled.id,
    })
    .await?;
    // One panel of every kind, about all the servers.
    let dashboard = create!(Dashboard::factory() { user_id: user.id }).await?;
    let mut panel_id = 0;

    for kind in PanelKind::ALL {
        let panel = create!(DashboardPanel::factory() { dashboard: &dashboard, kind }).await?;
        panel_id = panel.id;
    }

    // The records of every group: those out of reach must be left out.
    let everywhere = format!(
        "?servers={}&monitors={}&metrics=cpu.usage",
        joined(Server::query().pluck(Server::id).await?),
        joined(Monitor::query().pluck(Monitor::id).await?),
    );
    let mut paths: Vec<(String, bool)> = app
        .routes()
        .iter()
        .filter(|route| route.methods[0] == "GET")
        // It only opens to the accounts below the rules, and leads the others home.
        .filter(|route| route_name(&route.handler) != "sign_in_requirements::show")
        .filter_map(|route| {
            let name = route_name(&route.handler);
            let (_, requirement) = ROUTES.iter().find(|(known, _)| *known == name)?;
            let is_open = match requirement {
                Requirement::Open => true,
                Requirement::Needs(permission) => !permission.is_panel_wide(),
                Requirement::NeedsAny(permissions) => permissions.iter().any(|permission| !permission.is_panel_wide()),
                Requirement::AdminOnly => false,
            };
            let query = match name {
                name if name.contains("service_logs") || name == "server_services::show" => "?unit=nginx.service",
                name if name.contains("container_logs") || name == "server_containers::show" => "?container=web",
                "api::histories::index" => everywhere.as_str(),
                _ => "",
            };

            let path = inside
                .path_of(&route.uri)
                .replace("{dashboard}", &dashboard.id.to_string())
                .replace("{dashboard_panel}", &panel_id.to_string());

            is_open.then(|| (path + query, name.starts_with("api::")))
        })
        .collect();
    let page = format!("/servers/{}", inside.server.id);

    for tab in [
        "metrics",
        "services",
        "containers",
        "inventory",
        "terminal",
        "command",
        "history",
        "security",
        "firewall",
        "ssh_access",
        "settings",
    ] {
        paths.push((format!("{page}?tab={tab}"), false));
    }

    for path in [
        "/problems?state=resolved".to_owned(),
        format!("/problems?server={}", elsewhere.id),
        format!("/monitors/create?server={}", elsewhere.id),
        format!("/alert-rules/create?server={}", elsewhere.id),
    ] {
        paths.push((path, false));
    }

    for path in [
        format!("servers?group={}", elsewhere.server_group_id.unwrap()),
        format!("monitors?server={}", elsewhere.id),
        format!("problems?server={}", elsewhere.id),
        format!("commands?server={}", elsewhere.id),
        format!("commands?scheduled_command={}", inside.scheduled.id),
    ] {
        paths.push((format!("/api/v1/{path}"), true));
    }

    assert!(paths.len() > 50, "{}", paths.len());

    for (path, is_api) in paths {
        let request = app.get(&path).acting_as(&user);
        let response = if is_api {
            request.with_scopes(["state", "full"]).await
        } else {
            request.await
        };

        // The terminal is a WebSocket: a plain request that is let through is told so.
        let is_expected = if path.ends_with("/terminal") {
            response.status() == 426
        } else {
            response.status().is_success()
        };

        assert!(is_expected, "{path}: {} {}", response.status(), response.text());
        assert!(
            !response.text().contains(HIDDEN),
            "{path} shows it: {}",
            response.text()
        );
    }

    for (path, text) in [
        ("/", "permis-serveur"),
        ("/", "permis-saisie"),
        ("/problems", "permis-panne"),
        ("/monitors", "permis-sonde"),
        ("/analytics", "permis-serveur"),
        ("/alert-rules", "permis-regle"),
        ("/custom-metrics", "permis-metrique"),
        ("/scheduled-commands", "permis-programme"),
        ("/fleet", "permis-serveur"),
        ("/server-groups", "permis-groupe"),
    ] {
        app.get(path).acting_as(&user).await.assert_see(text);
    }

    Ok(())
}

#[laravel::test]
async fn the_figures_only_count_the_groups_of_the_role(app: Application) -> laravel::Result<()> {
    let inside = Records::create("permis").await?;
    Records::create(HIDDEN).await?;
    everything_else().await?;
    let user = account_for(&inside).await?;

    app.get("/api/v1/overview")
        .acting_as(&user)
        .with_scopes(["state"])
        .await
        .assert_ok()
        .assert_json(serde_json::json!({
            "servers": { "online": 1 },
            "monitors": { "online": 1 },
            "open_problems": { "warning": 2 },
        }));

    for path in ["servers", "monitors"] {
        app.get(format!("/api/v1/{path}"))
            .acting_as(&user)
            .with_scopes(["state"])
            .await
            .assert_ok()
            .assert_json(serde_json::json!({ "total": 1 }));
    }

    app.get("/")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see_html(r#">2<span class="sr-only"> en cours</span>"#);

    Ok(())
}

#[laravel::test]
async fn every_record_out_of_the_groups_is_not_found(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let inside = Records::create("permis").await?;
    let outside = Records::create(HIDDEN).await?;
    let user = account_for(&inside).await?;
    let mut tried = 0;

    for route in app.routes().iter() {
        let name = route_name(&route.handler);
        let path = outside.path_of(&route.uri);

        if path == route.uri || path.contains('{') || !ROUTES.iter().any(|(known, _)| *known == name) {
            continue;
        }

        let request = match route.methods[0].as_str() {
            "GET" => app.get(&path),
            "POST" => app.post(&path),
            "PUT" => app.put(&path),
            "PATCH" => app.patch(&path),
            "DELETE" => app.delete(&path),
            method => panic!("{method}"),
        };
        let request = request.acting_as(&user);
        let response = if name.starts_with("api::") {
            request.with_scopes(["state", "full"]).await
        } else {
            request.await
        };
        // Changing or deleting a group concerns the whole panel: refused before it is even looked for.
        let expected = if matches!(name, "server_groups::update" | "server_groups::destroy") {
            403
        } else {
            404
        };

        assert_eq!(response.status(), expected, "{:?} {path}", route.methods);
        tried += 1;
    }

    assert!(tried > 40, "{tried}");
    ssh.assert_nothing_ran();
    assert_eq!(Server::query().count().await?, 2);

    Ok(())
}

#[laravel::test]
async fn a_limited_role_cannot_reach_further_through_a_form(app: Application) -> laravel::Result<()> {
    fake_ssh(&app);
    let inside = Records::create("permis").await?;
    let outside = Records::create(HIDDEN).await?;
    let user = account_for(&inside).await?;
    let server_form = |group: String| {
        [
            ("name", "nouveau".to_owned()),
            ("host", "203.0.113.20".to_owned()),
            ("port", "22".to_owned()),
            ("username", "root".to_owned()),
            ("server_group_id", group),
        ]
    };
    let server_page = format!("/servers/{}", inside.server.id);

    for group in [String::new(), outside.group.id.to_string()] {
        app.post("/servers")
            .acting_as(&user)
            .form(server_form(group.clone()))
            .await
            .assert_invalid(&["server_group_id"]);
        app.put(&server_page)
            .acting_as(&user)
            .form(server_form(group))
            .await
            .assert_invalid(&["server_group_id"]);
    }

    assert_eq!(
        Server::find_or_fail(inside.server.id).await?.server_group_id,
        Some(inside.group.id)
    );

    for server in [String::new(), outside.server.id.to_string()] {
        let monitor = [
            ("name", "nouvelle".to_owned()),
            ("type", "tcp".to_owned()),
            ("target", "db.example.com:5432".to_owned()),
            ("server_id", server.clone()),
        ];

        for (method_is_put, path, form) in [
            (false, "/monitors".to_owned(), &monitor),
            (true, format!("/monitors/{}", inside.monitor.id), &monitor),
        ] {
            let request = if method_is_put { app.put(&path) } else { app.post(&path) };

            request.acting_as(&user).form(form).await.assert_invalid(&["server_id"]);
        }
    }

    for scope in [
        "all".to_owned(),
        format!("group:{}", outside.group.id),
        format!("server:{}", outside.server.id),
        // One that it does not see is enough.
        format!("server:{},server:{}", inside.server.id, outside.server.id),
    ] {
        let metric = [
            ("name", "nouvelle"),
            ("command", "id"),
            ("unit", "count"),
            ("scope", &scope),
        ];
        app.post("/custom-metrics")
            .acting_as(&user)
            .form(metric)
            .await
            .assert_invalid(&["scope"]);
        app.put(format!("/custom-metrics/{}", inside.metric.id))
            .acting_as(&user)
            .form(metric)
            .await
            .assert_invalid(&["scope"]);

        let command = [
            ("name", "nouvelle"),
            ("command", "id"),
            ("scope", &scope),
            ("frequency", "daily"),
            ("time", "03:00"),
            ("weekday", "1"),
            ("month_day", "1"),
        ];
        let rule = [
            ("name", "nouvelle"),
            ("metric", "cpu.usage"),
            ("operator", "above"),
            ("threshold", "50"),
            ("for_minutes", "0"),
            ("severity", "info"),
            ("scope", &scope),
        ];

        app.post("/scheduled-commands")
            .acting_as(&user)
            .form(command)
            .await
            .assert_invalid(&["scope"]);
        app.put(format!("/scheduled-commands/{}", inside.scheduled.id))
            .acting_as(&user)
            .form(command)
            .await
            .assert_invalid(&["scope"]);
        app.post("/alert-rules")
            .acting_as(&user)
            .form(rule)
            .await
            .assert_invalid(&["scope"]);
        app.put(format!("/alert-rules/{}", inside.rule.id))
            .acting_as(&user)
            .form(rule)
            .await
            .assert_invalid(&["scope"]);
    }

    // The metric of a server that it does not see is not a choice either.
    app.post("/alert-rules")
        .acting_as(&user)
        .form([
            ("name", "nouvelle"),
            ("metric", &outside.metric.metric_key()),
            ("operator", "above"),
            ("threshold", "50"),
            ("for_minutes", "0"),
            ("severity", "info"),
            ("scope", &format!("group:{}", inside.group.id)),
        ])
        .await
        .assert_invalid(&["metric"]);

    // Within its group everything works.
    app.post("/servers")
        .acting_as(&user)
        .form(server_form(inside.group.id.to_string()))
        .await
        .assert_redirect();
    app.get(&server_page)
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see("Aucun groupe");
    assert_eq!(Server::query().count().await?, 3);
    assert_eq!(Monitor::query().count().await?, 2);

    Ok(())
}

#[laravel::test]
async fn a_server_that_leaves_the_group_is_out_of_reach_at_once(app: Application) -> laravel::Result<()> {
    let inside = Records::create("permis").await?;
    let user = account_for(&inside).await?;
    let page = format!("/servers/{}", inside.server.id);
    app.get(&page).acting_as(&user).await.assert_ok();

    let mut server = inside.server.clone();
    update!(server {
        server_group_id: None::<i64>
    })
    .await?;
    app.get(&page).acting_as(&user).await.assert_not_found();

    // Without any group left, the role sees nothing rather than everything.
    let admin = User::factory().create().await?;
    app.delete(format!("/server-groups/{}", inside.group.id))
        .acting_as(&admin)
        .await
        .assert_redirect();
    app.get("/")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see("permis-serveur");
    app.get("/api/v1/servers")
        .acting_as(&user)
        .with_scopes(["state"])
        .await
        .assert_json(serde_json::json!({ "total": 0 }));

    Ok(())
}
