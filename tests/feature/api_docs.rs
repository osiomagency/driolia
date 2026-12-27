//! The description of the API is written by hand: these tests keep it true.

use std::collections::BTreeSet;

use laravel::model::create;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::{Map, Value, json};

use app::http::middleware::{ROUTES, Requirement, route_name};
use app::models::{
    CommandLog, CustomMetric, Inventory, MetricSample, Monitor, NotificationChannel, Problem, ScheduledCommand, Server,
    ServerGroup, User,
};
use app::services::ssh::{CommandResult, ServerConnectionError};
use app::support::scope::Scope;
use app::testing::fake_ssh;

const API: &str = "/api/v1";

async fn document(app: &Application) -> laravel::Result<Value> {
    let user = User::factory().viewer().create().await?;
    let response = app.get("/api-docs/openapi.json").acting_as(&user).await;
    response.assert_ok();

    Ok(response.json())
}

fn operations(document: &Value) -> impl Iterator<Item = (&String, &Value)> {
    document["paths"].as_object().unwrap().iter().map(|(path, item)| {
        assert_eq!(item.as_object().unwrap().keys().collect::<Vec<_>>(), ["get"], "{path}");
        (path, &item["get"])
    })
}

/// The id of the record that each parameter of a path stands for.
type Ids = [(&'static str, i64); 3];

/// One record of each kind.
async fn records() -> laravel::Result<Ids> {
    let group = ServerGroup::factory().create().await?;
    let inventory: Inventory = serde_json::from_value(json!({
        "hardware": { "processor": "EPYC" },
        "disks": [{ "name": "sda", "size": 1024, "model": "" }],
        "addresses": [{ "interface": "eth0", "address": "10.0.0.1/24" }],
        "ports": [{ "protocol": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd" }],
        "accounts": [{ "name": "root", "uid": 0, "shell": "/bin/bash" }],
        "updates": [{ "name": "openssl", "current": "1", "available": "2", "security": true }],
    }))?;
    let server = create!(Server::factory() { server_group_id: group.id, inventory }).await?;
    let monitor = create!(Monitor::factory() { server_id: server.id }).await?;
    let problem = create!(Problem::factory() { server: &server }).await?;
    create!(ScheduledCommand::factory() { scope: Scope::server(server.id) }).await?;
    create!(CustomMetric::factory() { scope: Scope::server(server.id) }).await?;
    NotificationChannel::factory().create().await?;
    create!(CommandLog::factory() { server: &server }).await?;
    create!(MetricSample::factory() { server: &server }).await?;
    create!(MetricSample::factory() { monitor: &monitor }).await?;
    // Never reached: most of what it has to say is null.
    create!(Server::factory().pending() { name: "zeta" }).await?;

    Ok([("server", server.id), ("monitor", monitor.id), ("problem", problem.id)])
}

/// What "Execute" sends in Swagger UI, which fills the form with the examples and the default values:
/// "/servers/1/services/logs?unit=nginx.service".
fn url(path: &str, operation: &Value, ids: &Ids) -> String {
    let query: Vec<_> = parameters(operation)
        .filter(|parameter| parameter["in"] == "query")
        .filter_map(|parameter| {
            let filled = [
                &parameter["example"],
                &parameter["schema"]["example"],
                &parameter["schema"]["default"],
            ];

            filled
                .into_iter()
                .find(|value| !value.is_null())
                .map(|value| pair(parameter, value))
        })
        .collect();

    let mut url = format!("{API}{path}?{}", query.join("&"));
    for (name, id) in ids {
        url = url.replace(&format!("{{{name}}}"), &id.to_string());

        if *name == "server" {
            url = url.replace("servers=1,2", &format!("servers={id}"));
        }
    }

    url
}

fn parameters(operation: &Value) -> impl Iterator<Item = &Value> {
    operation["parameters"].as_array().into_iter().flatten()
}

fn pair(parameter: &Value, value: &Value) -> String {
    let value = value.as_str().map_or_else(|| value.to_string(), str::to_owned);

    format!("{}={value}", parameter["name"].as_str().unwrap())
}

/// Follows "$ref": "#/components/schemas/Server".
fn resolve<'a>(document: &'a Value, node: &'a Value) -> &'a Value {
    match node["$ref"].as_str() {
        Some(reference) => document
            .pointer(reference.trim_start_matches('#'))
            .unwrap_or_else(|| panic!("{reference} does not exist")),
        None => node,
    }
}

/// Says where the value is not what the schema describes. A field that is not described is a mistake too.
fn mismatch(document: &Value, schema: &Value, value: &Value, place: &str) -> Option<String> {
    let schema = resolve(document, schema);

    if let Some(choices) = schema["anyOf"].as_array() {
        let mistakes: Vec<_> = choices
            .iter()
            .map(|choice| mismatch(document, choice, value, place))
            .collect::<Option<_>>()?;

        return Some(mistakes.join(" or "));
    }

    let kind = match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_f64() => "number",
        Value::Number(_) => "integer",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    let is_of_type = |name: &Value| name == kind || (name == "number" && kind == "integer");
    let is_expected = match &schema["type"] {
        Value::Array(types) => types.iter().any(is_of_type),
        name => is_of_type(name),
    };
    if !is_expected {
        return Some(format!("{place} is of type {kind}, not {}", schema["type"]));
    }
    if value.is_string() && schema["enum"].as_array().is_some_and(|values| !values.contains(value)) {
        return Some(format!("{place} is {value}"));
    }

    match value {
        Value::Array(items) => items
            .iter()
            .enumerate()
            .find_map(|(index, item)| mismatch(document, &schema["items"], item, &format!("{place}.{index}"))),
        Value::Object(fields) => mismatched_field(document, schema, fields, place),
        _ => None,
    }
}

fn mismatched_field(document: &Value, schema: &Value, fields: &Map<String, Value>, place: &str) -> Option<String> {
    let missing = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .find(|name| !fields.contains_key(*name));
    if let Some(name) = missing {
        return Some(format!("{place}.{name} is missing"));
    }
    // The links of a paginator, described as a whole.
    if schema["properties"].is_null() && schema["additionalProperties"].is_null() {
        return None;
    }

    fields.iter().find_map(|(name, value)| {
        let place = format!("{place}.{name}");

        match (&schema["properties"][name], &schema["additionalProperties"]) {
            (Value::Null, Value::Null) => Some(format!("{place} is not described")),
            (Value::Null, Value::Bool(true)) => None,
            (Value::Null, others) => mismatch(document, others, value, &place),
            (property, _) => mismatch(document, property, value, &place),
        }
    })
}

fn assert_described(document: &Value, operation: &Value, response: &TestResponse, url: &str) {
    let status = response.status().as_u16().to_string();
    let answer = resolve(document, &operation["responses"][&status]);
    assert!(
        !answer.is_null(),
        "{url} answered {status}, which is not described: {}",
        response.text()
    );

    let schema = &answer["content"]["application/json"]["schema"];
    if let Some(mistake) = mismatch(document, schema, &response.json(), "answer") {
        panic!("{url} ({status}): {mistake}");
    }
}

#[laravel::test]
async fn the_documentation_is_a_page_of_the_panel(app: Application) -> laravel::Result<()> {
    let viewer = User::factory().viewer().create().await?;

    for path in ["/api-docs", "/api-docs/openapi.json"] {
        app.get(path).await.assert_redirect_to("/login");
    }
    app.get("/api-docs")
        .acting_as(&viewer)
        .await
        .assert_ok()
        .assert_see("/api-docs/openapi.json");
    app.get("/api-tokens").acting_as(&viewer).await.assert_see("/api-docs");

    let address = document(&app).await?["servers"][0]["url"].as_str().unwrap().to_owned();
    assert!(address.starts_with("http") && address.ends_with(API), "{address}");

    Ok(())
}

#[laravel::test]
async fn every_route_of_the_api_is_described_with_what_it_asks(app: Application) -> laravel::Result<()> {
    let document = document(&app).await?;
    let described: BTreeSet<_> = operations(&document).map(|(path, _)| format!("{API}{path}")).collect();
    let routes: Vec<_> = app
        .routes()
        .iter()
        .filter(|route| route.uri.starts_with(API) && !route.uri.ends_with("{fallback}"))
        .map(|route| (route.uri.clone(), route_name(&route.handler).to_owned()))
        .collect();
    assert_eq!(described, routes.iter().map(|(uri, _)| uri.clone()).collect());

    for (uri, name) in routes {
        let operation = &document["paths"][&uri[API.len()..]]["get"];
        let (_, requirement) = ROUTES.iter().find(|(route, _)| *route == name).unwrap();

        if let Requirement::Needs(permission) = requirement {
            let description = operation["description"].as_str().unwrap_or_default();
            assert!(
                description.contains(permission.label()),
                "{uri} does not name its permission"
            );
        }

        let in_path: Vec<_> = parameters(operation)
            .filter(|parameter| parameter["in"] == "path")
            .map(|parameter| format!("{{{}}}", parameter["name"].as_str().unwrap()))
            .collect();
        assert_eq!(in_path.len(), uri.matches('{').count(), "{uri}");
        assert!(in_path.iter().all(|parameter| uri.contains(parameter)), "{uri}");
    }

    Ok(())
}

#[laravel::test]
async fn every_answer_is_the_one_described(app: Application) -> laravel::Result<()> {
    fake_ssh(&app)
        .respond_to(
            "systemctl list-units",
            CommandResult::new("nginx.service loaded active running Web server\n", 0),
        )
        .respond_to(
            "docker ps",
            CommandResult::new(
                r#"{"ID":"3f4e","Names":"web","Image":"nginx","State":"running","Status":"Up","Ports":""}"#,
                0,
            ),
        )
        .respond_to("ps ", CommandResult::new("812 www-data 4.2 1.3 nginx: worker\n", 0));
    let document = document(&app).await?;
    let ids = records().await?;

    for (path, operation) in operations(&document) {
        // One account each, since the number of requests is limited.
        let user = User::factory().create().await?;
        let url = url(path, operation, &ids);
        let response = app.get(&url).acting_as(&user).with_scopes(["state", "full"]).await;
        response.assert_ok();
        assert_described(&document, operation, &response, &url);
        for list in ["data", "series", "servers"] {
            assert_ne!(
                response.json()[list],
                json!([]),
                "{url} answered an empty list: nothing was compared"
            );
        }

        let response = app.get(&url).acting_as(&user).with_scopes(["state"]).await;
        let is_full = operation["security"][0]["token"] == json!(["full"]);
        assert_eq!(
            response.status() == 403,
            is_full,
            "{url} with a token for the state only"
        );
        assert_described(&document, operation, &response, &url);
    }

    Ok(())
}

#[laravel::test]
async fn the_parameters_are_those_described(app: Application) -> laravel::Result<()> {
    fake_ssh(&app);
    let document = document(&app).await?;
    let ids = records().await?;

    for (path, operation) in operations(&document) {
        let user = User::factory().create().await?;
        let url = url(path, operation, &ids);

        for parameter in parameters(operation).filter(|parameter| parameter["in"] == "query") {
            // Those that Swagger UI leaves empty.
            let example = &parameter["x-example"];
            if example.is_null() {
                continue;
            }
            let name = parameter["name"].as_str().unwrap();
            // The end of a period and its precision ask for a beginning.
            let from = if ["to", "points"].contains(&name) {
                "&from=2026-12-26T00:00:00Z"
            } else {
                ""
            };

            app.get(format!("{url}&{}{from}", pair(parameter, example)))
                .acting_as(&user)
                .await
                .assert_ok();
        }

        if parameters(operation).any(|parameter| parameter["in"] == "query") {
            // The logs only know the name they ask for: any other parameter is ignored.
            let (url, status) = if operation["responses"]["400"].is_null() {
                (format!("{url}&inconnu=1"), 422)
            } else {
                (url.split('?').next().unwrap().to_owned(), 400)
            };
            let response = app.get(&url).acting_as(&user).await;
            response.assert_status(status);
            assert_described(&document, operation, &response, &url);
        }
    }

    Ok(())
}

#[laravel::test]
async fn the_errors_are_described_too(app: Application) -> laravel::Result<()> {
    fake_ssh(&app).fail_on(
        "systemctl",
        ServerConnectionError::Failed("Le serveur est injoignable.".into()),
    );
    let document = document(&app).await?;
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let services = format!("/servers/{}/services", server.id);

    for (path, asked, status) in [
        ("/servers/{server}", "/servers/999999999", 404),
        ("/servers/{server}/services", services.as_str(), 502),
    ] {
        let response = app.get(format!("{API}{asked}")).acting_as(&user).await;
        response.assert_status(status);
        assert_described(&document, &document["paths"][path]["get"], &response, asked);
    }

    let response = app.get(format!("{API}/me")).await;
    response.assert_unauthorized();
    assert_described(&document, &document["paths"]["/me"]["get"], &response, "/me");

    for _ in 0..120 {
        app.get(format!("{API}/me")).acting_as(&user).await;
    }
    let response = app.get(format!("{API}/me")).acting_as(&user).await;
    response.assert_status(429);
    assert_described(&document, &document["paths"]["/me"]["get"], &response, "/me");

    Ok(())
}
