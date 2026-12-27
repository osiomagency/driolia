use laravel::auth::{Authenticate, RequireScopes};
use laravel::http::middleware::Throttle;
use laravel::prelude::*;

use crate::http::handlers::api::{
    api_alert_rules, api_channels, api_custom_metrics, api_monitors, api_problems, api_scheduled_commands,
    api_server_containers, api_server_groups, api_server_processes, api_server_services, api_servers, api_users,
    commands, histories, me, metrics, monitor_history, monitor_samples, overview, server_container_logs,
    server_history, server_samples, server_service_logs,
};
use crate::http::handlers::api_tokens::{FULL_SCOPE, STATE_SCOPE};
use crate::http::middleware::{authorize, ensure_token_access};

/// Everything the panel knows, read-only. The endpoints are described in resources/openapi.json, which feeds the
/// page of Swagger UI. What each asks of the role of the account is listed in
/// src/http/middleware/permissions.rs.
pub fn routes(route: &mut Router) {
    route
        .middleware((
            Authenticate,
            ensure_token_access,
            Throttle::per_minute(120).bucket("api"),
            RequireScopes::all([STATE_SCOPE]),
            authorize,
        ))
        .group(|route| {
            route.get("/me", me::show);
            route.get("/overview", overview::show);
            route.get("/metrics", metrics::index);
            route.get("/server-groups", api_server_groups::index);
            route.get("/history", histories::index);
            route.get("/problems", api_problems::index);
            route.get("/problems/{problem}", api_problems::show);

            route.get("/servers", api_servers::index);
            route.get("/servers/{server}", api_servers::show);
            route.get("/servers/{server}/history", server_history::show);
            route.get("/servers/{server}/samples", server_samples::index);

            route.get("/monitors", api_monitors::index);
            route.get("/monitors/{monitor}", api_monitors::show);
            route.get("/monitors/{monitor}/history", monitor_history::show);
            route.get("/monitors/{monitor}/samples", monitor_samples::index);

            // Each of these opens a connection to the server.
            route
                .middleware(Throttle::per_minute(20).bucket("api-live"))
                .group(|route| {
                    route.get("/servers/{server}/services", api_server_services::index);
                    route.get("/servers/{server}/containers", api_server_containers::index);
                    route.get("/servers/{server}/processes", api_server_processes::index);
                });

            // What an account that can only look does not see in the panel either.
            route.middleware(RequireScopes::all([FULL_SCOPE])).group(|route| {
                route.get("/commands", commands::index);
                route.get("/scheduled-commands", api_scheduled_commands::index);
                route.get("/alert-rules", api_alert_rules::index);
                route.get("/custom-metrics", api_custom_metrics::index);
                route.get("/channels", api_channels::index);
                route.get("/users", api_users::index);

                route
                    .middleware(Throttle::per_minute(20).bucket("api-live"))
                    .group(|route| {
                        route.get("/servers/{server}/services/logs", server_service_logs::show);
                        route.get("/servers/{server}/containers/logs", server_container_logs::show);
                    });
            });
        });
}
