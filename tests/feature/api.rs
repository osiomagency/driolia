use std::collections::BTreeMap;

use laravel::auth::PersonalAccessToken;
use laravel::model::{create, update};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use serde_json::json;

use app::models::{
    AlertRule, CommandLog, Inventory, MetricSample, Monitor, NotificationChannel, Problem, Reading, Resolution,
    ScheduledCommand, Server, ServerGroup, Severity, User,
};
use app::services::ssh::{CommandResult, ServerConnectionError};
use app::testing::fake_ssh;

const FULL_PATHS: [&str; 8] = [
    "/commands",
    "/scheduled-commands",
    "/alert-rules",
    "/custom-metrics",
    "/channels",
    "/users",
    "/servers/1/services/logs?unit=nginx.service",
    "/servers/1/containers/logs?container=web",
];

fn app_with_allow_list() -> Application {
    app::testing::configure()
        .with_env("PANEL_ALLOWED_EMAILS", "owner@example.com")
        .create()
}

#[laravel::test]
async fn a_token_made_in_the_panel_opens_the_api_until_it_is_revoked(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { name: "Noa" }).await?;

    let response = app
        .post("/api-tokens")
        .acting_as(&user)
        .form([("name", "Grafana"), ("access", "state"), ("lifetime", "30")])
        .await;
    response
        .assert_redirect_to("/api-tokens")
        .assert_session_has("status", "Jeton « Grafana » créé.");
    let page = app
        .get("/api-tokens")
        .acting_as(&user)
        .with_cookies_from(&response)
        .await;
    page.assert_ok().assert_see("Copie-le maintenant");
    let text = page.text();
    let start = text.find("driolia_").expect("the token should be shown");
    let token: String = text[start..]
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || "_-".contains(*character))
        .collect();

    app.get("/api/v1/me")
        .token(&token)
        .await
        .assert_ok()
        .assert_json(json!({ "name": "Noa", "role": "admin", "token": { "name": "Grafana", "scopes": ["state"] } }));
    app.get("/api-tokens")
        .acting_as(&user)
        .await
        .assert_see("Grafana")
        .assert_dont_see(&token);

    let id = PersonalAccessToken::of(&user).await?[0].id;
    let stranger = User::factory().create().await?;
    app.delete(format!("/api-tokens/{id}"))
        .acting_as(&stranger)
        .await
        .assert_not_found();
    app.delete(format!("/api-tokens/{id}"))
        .acting_as(&user)
        .await
        .assert_redirect_to("/api-tokens");
    app.get("/api/v1/me").token(&token).await.assert_unauthorized();

    Ok(())
}

#[laravel::test]
async fn nothing_opens_without_a_token(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let expired = PersonalAccessToken::create(&user, "Vieux")
        .scopes(["state"])
        .expires_in(1.hour())
        .await?;
    app.travel(2.hours());

    for path in ["/me", "/overview", "/servers", "/problems"].iter().chain(&FULL_PATHS) {
        app.get(format!("/api/v1{path}")).await.assert_unauthorized();
    }
    app.get("/api/v1/servers")
        .token(expired.plain_text())
        .await
        .assert_unauthorized();
    // Nor does a token open the pages of the panel.
    let token = PersonalAccessToken::create(&user, "Neuf").await?;
    app.get("/users")
        .token(token.plain_text())
        .await
        .assert_redirect_to("/login");

    Ok(())
}

#[laravel::test]
async fn a_token_never_opens_more_than_it_was_given_nor_than_its_account(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    let admin = User::factory().create().await?;
    let viewer = User::factory().viewer().create().await?;
    Server::factory().create().await?;

    for path in FULL_PATHS {
        let path = format!("/api/v1{path}");

        app.get(&path)
            .acting_as(&admin)
            .with_scopes(["state"])
            .await
            .assert_forbidden();
        app.get(&path)
            .acting_as(&viewer)
            .with_scopes(["state", "full"])
            .await
            .assert_forbidden();
    }
    ssh.assert_nothing_ran();
    app.get("/api/v1/servers")
        .acting_as(&viewer)
        .with_scopes(["state"])
        .await
        .assert_ok();

    app.post("/api-tokens")
        .acting_as(&viewer)
        .form([("name", "Trop"), ("access", "full"), ("lifetime", "30")])
        .await
        .assert_invalid_messages(&[("access", "Ton rôle ne permet rien de plus que l'état des serveurs.")]);
    app.get("/api-tokens")
        .acting_as(&viewer)
        .await
        .assert_ok()
        .assert_dont_see("/scheduled-commands");

    Ok(())
}

#[laravel::test(app = app_with_allow_list)]
async fn a_token_stops_working_when_its_account_leaves_the_allow_list(app: Application) -> laravel::Result<()> {
    for (email, status) in [("owner@example.com", 200), ("gone@example.com", 403)] {
        let user = create!(User::factory() { email }).await?;
        let token = PersonalAccessToken::create(&user, "Script").await?;

        app.get("/api/v1/me")
            .token(token.plain_text())
            .await
            .assert_status(status);
    }

    Ok(())
}

#[laravel::test]
async fn wrong_token_settings_are_explained(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    for (name, access, lifetime, field, message) in [
        ("", "state", "30", "name", "Donne un nom à ce jeton."),
        ("A", "root", "30", "access", "Choisis un accès."),
        ("A", "state", "5000", "lifetime", "Choisis une durée."),
        ("A", "state", "", "lifetime", "Choisis une durée."),
    ] {
        app.post("/api-tokens")
            .acting_as(&user)
            .form([("name", name), ("access", access), ("lifetime", lifetime)])
            .await
            .assert_invalid_messages(&[(field, message)]);
    }

    app.assert_database_count("personal_access_tokens", 0).await;

    Ok(())
}

#[laravel::test]
async fn the_servers_come_without_their_secrets(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let group = create!(ServerGroup::factory() { name: "Production" }).await?;
    let inventory: Inventory = serde_json::from_str(r#"{ "hardware": { "processor": "EPYC" } }"#)?;
    let server = create!(Server::factory() { name: "web-1", server_group_id: group.id, inventory }).await?;
    create!(Server::factory().pending() { name: "zeta", connect_token: "jeton-secret" }).await?;

    let list = app.get("/api/v1/servers").acting_as(&user).await;
    list.assert_ok().assert_json_count_at("data", 2).assert_json(json!({
        "total": 2,
        "data": [{
            "name": "web-1",
            "status": "online",
            "group": { "id": group.id, "name": "Production" },
            "info": { "cores": 4 },
            "metrics": { "cpu.usage": 12.0 },
        }],
    }));
    let details = app.get(format!("/api/v1/servers/{}", server.id)).acting_as(&user).await;
    details.assert_ok().assert_json(json!({
        "id": server.id,
        "filesystems": [{ "mount": "/", "percent": 25.0 }],
        "inventory": { "hardware": { "processor": "EPYC" } },
    }));

    for body in [list.text(), details.text()] {
        for secret in [
            "private_key",
            "test-private-key",
            "connect_token",
            "jeton-secret",
            "host_key",
            "counters",
        ] {
            assert!(!body.contains(secret), "{secret} should not be there");
        }
    }

    app.get(format!("/api/v1/servers?group={}", group.id))
        .acting_as(&user)
        .await
        .assert_json_count_at("data", 1);
    app.get("/api/v1/servers?status=pending")
        .acting_as(&user)
        .await
        .assert_json_path("data.0.name", "zeta");
    app.get("/api/v1/servers/999999999")
        .acting_as(&user)
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test]
async fn a_misspelt_filter_is_refused_rather_than_ignored(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    for (query, field, message) in [
        ("status=down", "status", "Valeur non valide."),
        ("groupe=1", "groupe", "Paramètre inconnu."),
        ("per_page=beaucoup", "per_page", "Valeur non valide."),
    ] {
        app.get(format!("/api/v1/servers?{query}"))
            .acting_as(&user)
            .await
            .assert_status(422)
            .assert_json(json!({ "errors": { field: [message] } }));
    }

    Ok(())
}

#[laravel::test]
async fn long_lists_come_by_pages(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    for name in ["a", "b", "c"] {
        create!(Server::factory() { name }).await?;
    }

    let first = app
        .get("/api/v1/servers?status=online&per_page=2")
        .acting_as(&user)
        .await;
    first.assert_json_count_at("data", 2);
    let body = first.json();
    let next = body["next_page_url"].as_str().unwrap();
    assert!(next.contains("status=online") && next.contains("per_page=2"), "{next}");

    app.get("/api/v1/servers?status=online&per_page=2&page=2")
        .acting_as(&user)
        .await
        .assert_json_count_at("data", 1)
        .assert_json_path("data.0.name", "c");

    Ok(())
}

#[laravel::test]
async fn every_sample_can_be_copied_a_page_after_the_other(app: Application) -> laravel::Result<()> {
    app.travel_to("2026-12-26T10:00:00Z".parse::<Timestamp>()?);
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let start = laravel::now().timestamp() - 5.minutes();
    for minute in 0..5 {
        create!(MetricSample::factory() { server: &server, recorded_at: start + minute.minutes() }).await?;
    }
    let summary: std::collections::BTreeMap<_, _> =
        [("cpu.usage".to_owned(), Reading::Summary(1.0, 2.0, 3.0, 60))].into();
    create!(MetricSample::factory() {
        server: &server,
        resolution: Resolution::Hour.seconds(),
        readings: summary,
    })
    .await?;
    MetricSample::factory().create().await?;

    let base = format!("/api/v1/servers/{}/samples", server.id);
    let mut url = format!("{base}?per_page=2");
    let mut times = Vec::new();
    loop {
        let page = app.get(&url).acting_as(&user).await;
        page.assert_ok();
        let body = page.json();
        times.extend(
            body["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|sample| sample["recorded_at"].as_str().unwrap().to_owned()),
        );
        match body["next_page_url"].as_str() {
            Some(next) => url = next[next.find("/api/").unwrap()..].to_owned(),
            None => break,
        }
    }
    assert_eq!(times.len(), 5);
    assert!(times.is_sorted());

    app.get(format!("{base}?from=2026-12-26T09:56:00Z&to=2026-12-26T09:58:00Z"))
        .acting_as(&user)
        .await
        .assert_json_count_at("data", 2)
        .assert_json_path(
            "data.0.readings",
            json!({ "up": 1.0, "cpu.usage": 12.0, "memory.used_percent": 25.0 }),
        );
    app.get(format!("{base}?resolution=hour"))
        .acting_as(&user)
        .await
        .assert_json_path(
            "data.0.readings",
            json!({ "cpu.usage": { "lowest": 1.0, "average": 2.0, "highest": 3.0, "count": 60 } }),
        );

    Ok(())
}

#[laravel::test]
async fn the_history_holds_the_wanted_metrics(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let monitor = Monitor::factory().create().await?;
    create!(MetricSample::factory() { server: &server }).await?;
    create!(MetricSample::factory() { monitor: &monitor }).await?;

    app.get(format!(
        "/api/v1/servers/{}/history?range=1h&metrics=cpu.usage,memory",
        server.id
    ))
    .acting_as(&user)
    .await
    .assert_ok()
    .assert_json_count_at("series", 1)
    .assert_json(json!({
        "range": "1h",
        "series": [{ "key": "cpu.usage", "unit": "percent", "points": [{ "average": 12.0 }] }],
    }));
    app.get(format!("/api/v1/monitors/{}/history", monitor.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_json_count_at("series", 3);
    app.get(format!("/api/v1/monitors/{}/samples", monitor.id))
        .acting_as(&user)
        .await
        .assert_json_count_at("data", 1);

    Ok(())
}

#[laravel::test]
async fn a_history_can_cover_any_period(app: Application) -> laravel::Result<()> {
    app.travel_to("2026-12-26T10:00:00Z".parse::<Timestamp>()?);
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let path = format!("/api/v1/servers/{}/history", server.id);

    for minute in 0..60 {
        record(
            &server,
            Resolution::Minute,
            "2026-12-26T08:00:00Z",
            minute,
            f64::from(minute as i32),
        )
        .await?;
    }
    // Minutes are no longer kept that far back, quarters are.
    record(&server, Resolution::Quarter, "2026-12-20T08:00:00Z", 0, 40.0).await?;
    record(&server, Resolution::Quarter, "2026-12-20T08:00:00Z", 15, 50.0).await?;

    app.get(format!(
        "{path}?from=2026-12-26T08:10:00Z&to=2026-12-26T08:19:59Z&metrics=cpu.usage"
    ))
    .acting_as(&user)
    .await
    .assert_ok()
    .assert_json_count_at("series.0.points", 10)
    .assert_json_missing_path("range")
    .assert_json(json!({
        "from": "2026-12-26T08:10:00Z",
        "to": "2026-12-26T08:19:59Z",
        "step": 60,
        "gap_seconds": 300,
        "series": [{ "key": "cpu.usage", "points": [{ "time": "2026-12-26T08:10:00Z", "average": 10.0 }] }],
    }));
    app.get(format!(
        "{path}?from=2026-12-26T08:00:00Z&to=2026-12-26T08:59:00Z&points=6"
    ))
    .acting_as(&user)
    .await
    .assert_ok()
    .assert_json_count_at("series.0.points", 6)
    .assert_json(json!({ "step": 600, "series": [{ "points": [{ "lowest": 0.0, "average": 4.5, "highest": 9.0 }] }] }));
    // The quarter that began before the period covers its beginning.
    app.get(format!("{path}?from=2026-12-20T08:10:00Z&to=2026-12-20T08:20:00Z"))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_json_count_at("series.0.points", 2)
        .assert_json(json!({ "step": 900, "series": [{ "points": [{ "average": 40.0 }] }] }));

    for (query, field) in [
        ("from=2026-12-26T09:00:00Z&to=2026-12-26T08:00:00Z", "from"),
        ("from=hier", "from"),
        ("to=2026-12-26T08:00:00Z", "to"),
        ("points=10", "points"),
        ("range=1h&from=2026-12-26T08:00:00Z", "range"),
    ] {
        app.get(format!("{path}?{query}"))
            .acting_as(&user)
            .await
            .assert_invalid(&[field]);
    }

    Ok(())
}

#[laravel::test]
async fn one_call_gives_the_history_of_several_servers(app: Application) -> laravel::Result<()> {
    let user = User::factory().viewer().create().await?;
    let web = create!(Server::factory() { name: "web-1" }).await?;
    let database = create!(Server::factory() { name: "base-1" }).await?;
    let other = Server::factory().create().await?;
    let monitor = create!(Monitor::factory() { name: "Site" }).await?;

    for server in [&web, &database, &other] {
        create!(MetricSample::factory() { server: server }).await?;
    }
    create!(MetricSample::factory() { monitor: &monitor }).await?;

    let query = format!("servers={},{},999999999&monitors={}", web.id, database.id, monitor.id);
    let response = app
        .get(format!("/api/v1/history?{query}&metrics=cpu.usage,up&range=1h"))
        .acting_as(&user)
        .with_scopes(["state"])
        .await;
    response
        .assert_ok()
        .assert_json_count_at("servers", 2)
        .assert_json_count_at("monitors", 1)
        .assert_json_count_at("servers.0.series", 2)
        .assert_json(json!({
            "range": "1h",
            "servers": [
                { "id": database.id, "name": "base-1", "series": [{ "key": "up" }, { "key": "cpu.usage" }] },
                { "id": web.id, "name": "web-1" },
            ],
            "monitors": [{ "id": monitor.id, "name": "Site" }],
        }));

    let too_many: Vec<_> = (1..=51).map(|id: i64| id.to_string()).collect();
    let too_many_metrics = vec!["cpu.usage"; 21].join(",");

    for (query, field) in [
        ("metrics=cpu.usage".to_owned(), "servers"),
        ("servers=web-1&metrics=cpu.usage".to_owned(), "servers"),
        ("monitors=1,x&metrics=cpu.usage".to_owned(), "monitors"),
        (format!("servers={}&metrics=cpu.usage", too_many.join(",")), "servers"),
        ("servers=1".to_owned(), "metrics"),
        (format!("servers=1&metrics={too_many_metrics}"), "metrics"),
        ("servers=1&metrics=cpu.usage&group=1".to_owned(), "group"),
    ] {
        app.get(format!("/api/v1/history?{query}"))
            .acting_as(&user)
            .await
            .assert_invalid(&[field]);
    }

    Ok(())
}

#[laravel::test]
async fn the_problems_are_filtered(app: Application) -> laravel::Result<()> {
    app.travel_to("2026-12-26T10:00:00Z".parse::<Timestamp>()?);
    let user = create!(User::factory() { name: "Noa" }).await?;
    let server = create!(Server::factory() { name: "web-1" }).await?;
    let monitor = Monitor::factory().create().await?;
    let mut open = create!(Problem::factory() { server: &server, severity: Severity::Critical }).await?;
    update!(open {
        acknowledged_by: user.id,
        note: "J'y suis"
    })
    .await?;
    let old = laravel::now().timestamp() - 48.hours();
    create!(Problem::factory().resolved() { monitor: &monitor, breached_since: old, resolved_at: old }).await?;

    for (query, count) in [
        ("", 2),
        ("state=open", 1),
        ("state=pending", 0),
        ("severity=critical", 1),
        ("severity=info", 0),
        ("since=2026-12-26T00:00:00Z", 1),
    ] {
        app.get(format!("/api/v1/problems?{query}"))
            .acting_as(&user)
            .await
            .assert_ok()
            .assert_json_count_at("data", count);
    }
    app.get(format!("/api/v1/problems/{}", open.id))
        .acting_as(&user)
        .await
        .assert_json(json!({
            "source": "web-1",
            "severity": "critical",
            "metric": "cpu.usage",
            "duration_seconds": 300,
            "acknowledged_by": "Noa",
            "note": "J'y suis",
        }));

    Ok(())
}

#[laravel::test]
async fn what_runs_on_a_server_is_read_live(app: Application) -> laravel::Result<()> {
    let ssh = fake_ssh(&app);
    ssh.respond_to(
        "systemctl list-units",
        CommandResult::new("nginx.service loaded active running Web server\n", 0),
    )
    .respond_to("journalctl", CommandResult::new("started\n", 0))
    .fail_on(
        "docker ps",
        ServerConnectionError::Failed("Docker ne répond pas.".into()),
    );
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let base = format!("/api/v1/servers/{}", server.id);

    app.get(format!("{base}/services"))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_json_path("data.0.unit", "nginx.service");
    app.get(format!("{base}/services/logs?unit=nginx.service"))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_json(json!({ "unit": "nginx.service", "logs": "started\n" }));
    app.get(format!("{base}/containers"))
        .acting_as(&user)
        .await
        .assert_status(502)
        .assert_json_path("message", "Docker ne répond pas.");
    app.get(format!("{base}/services/logs?unit=nginx.service;reboot"))
        .acting_as(&user)
        .await
        .assert_status(400);

    Ok(())
}

#[laravel::test]
async fn the_settings_and_the_commands_come_with_a_full_token(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { name: "Noa" }).await?;
    let server = Server::factory().create().await?;
    create!(CommandLog::factory() { server: &server, user: &user, command: "uptime" }).await?;
    ScheduledCommand::factory().create().await?;
    NotificationChannel::factory().create().await?;
    let rule_count = AlertRule::query().count().await? as usize;

    app.get("/api/v1/commands")
        .acting_as(&user)
        .await
        .assert_json(json!({ "data": [{ "command": "uptime", "user": "Noa", "exit_code": 0 }] }));
    app.get("/api/v1/scheduled-commands")
        .acting_as(&user)
        .await
        .assert_json(json!({ "data": [{ "frequency": "daily", "weekday": null }] }));
    app.get("/api/v1/alert-rules")
        .acting_as(&user)
        .await
        .assert_json_count_at("data", rule_count);
    app.get("/api/v1/custom-metrics").acting_as(&user).await.assert_ok();
    // The address of a webhook is enough to write to it.
    app.get("/api/v1/channels")
        .acting_as(&user)
        .await
        .assert_json(json!({ "data": [{ "type": "webhook", "target": "hooks.example.com" }] }))
        .assert_dont_see("/alerts");
    app.get("/api/v1/users")
        .acting_as(&user)
        .await
        .assert_json(json!({ "data": [{ "name": "Noa", "role": "admin", "has_two_factor": false }] }))
        .assert_dont_see("password");

    Ok(())
}

#[laravel::test]
async fn the_overview_the_groups_and_the_catalog_answer(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let group = ServerGroup::factory().create().await?;
    let server = create!(Server::factory() { server_group_id: group.id }).await?;
    Server::factory().offline().create().await?;
    Monitor::factory().create().await?;
    create!(Problem::factory() { server: &server }).await?;

    app.get("/api/v1/overview").acting_as(&user).await.assert_json(json!({
        "servers": { "online": 1, "offline": 1, "cores": 4 },
        "monitors": { "online": 1, "offline": 0 },
        "open_problems": { "critical": 0, "warning": 1, "info": 0 },
    }));
    app.get("/api/v1/server-groups")
        .acting_as(&user)
        .await
        .assert_json(json!({ "data": [{ "id": group.id, "server_ids": [server.id] }] }));
    app.get("/api/v1/metrics")
        .acting_as(&user)
        .await
        .assert_json_fragment(json!({ "key": "cpu.usage", "label": "Processeur utilisé", "unit": "percent" }));

    Ok(())
}

#[laravel::test]
async fn the_api_changes_nothing(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;

    for path in ["/api/v1/servers".to_owned(), format!("/api/v1/servers/{}", server.id)] {
        app.post(&path).acting_as(&user).await.assert_status(405);
        app.delete(&path).acting_as(&user).await.assert_status(405);
    }

    Ok(())
}

/// The processor use of a server, this many minutes after a date.
async fn record(server: &Server, resolution: Resolution, date: &str, minute: i64, usage: f64) -> laravel::Result<()> {
    create!(MetricSample::factory() {
        server: server,
        resolution: resolution.seconds(),
        recorded_at: date.parse::<Timestamp>()? + minute.minutes(),
        readings: BTreeMap::from([("cpu.usage".to_owned(), Reading::Value(usage))]),
    })
    .await?;

    Ok(())
}
