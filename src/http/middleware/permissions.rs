//! What each route asks of the role of the account. A route that is not in the list is for the
//! administrators only: forgetting one closes it.

use laravel::http::{Next, middleware};
use laravel::prelude::*;

use crate::models::{AlertRule, CustomMetric, Monitor, Permission, Problem, ScheduledCommand};
use crate::support::rights::Rights;

#[derive(Clone, Copy, Debug)]
pub enum Requirement {
    /// Every account that is signed in: the state of the servers, and one's own account.
    Open,
    Needs(Permission),
    /// One of them is enough to open the page, which then only shows what goes with those the role has.
    NeedsAny(&'static [Permission]),
    /// Whoever holds it could take over every account, so no role can be given it.
    AdminOnly,
}

use Permission::*;
use Requirement::*;

/// By handler, without `app::http::handlers::`. The routes of the pages, then those of the API.
pub const ROUTES: [(&str, Requirement); 183] = [
    ("servers::index", Open),
    ("servers::show", Open),
    ("dashboards::index", Open),
    ("dashboards::create", Open),
    ("dashboards::store", Open),
    ("dashboards::show", Open),
    ("dashboards::edit", Open),
    ("dashboards::update", Open),
    ("dashboards::destroy", Open),
    ("dashboard_copies::store", Open),
    ("dashboard_layouts::update", Open),
    ("dashboard_scopes::update", Open),
    ("dashboard_panel_scopes::update", Open),
    ("dashboard_panels::create", Open),
    ("dashboard_panels::store", Open),
    ("dashboard_panels::edit", Open),
    ("dashboard_panels::update", Open),
    ("dashboard_panels::destroy", Open),
    ("dashboard_panel_copies::store", Open),
    ("dashboard_panel_previews::store", Open),
    ("servers::create", Needs(ManageServers)),
    ("servers::store", Needs(ManageServers)),
    ("servers::update", Needs(ManageServers)),
    ("servers::destroy", Needs(DeleteServers)),
    ("server_checks::store", Open),
    ("server_processes::index", Open),
    ("server_metric_exports::show", Open),
    ("server_inventories::store", Open),
    ("server_services::index", Open),
    ("server_services::store", Needs(ControlServices)),
    ("server_services::show", Needs(ReadLogs)),
    ("server_containers::index", Open),
    ("server_containers::store", Needs(ControlServices)),
    ("server_containers::show", Needs(ReadLogs)),
    ("server_host_keys::destroy", Needs(ManageServers)),
    ("server_agents::show", Needs(ManageServers)),
    ("server_agents::store", Needs(ManageServers)),
    ("server_agents::destroy", Needs(ManageServers)),
    ("server_agent_updates::show", Needs(ManageServers)),
    ("server_agent_updates::store", Needs(ManageServers)),
    ("agent_updates::store", Needs(ManageServers)),
    ("server_connections::update", Needs(ManageServers)),
    ("server_reboots::store", Needs(RebootServers)),
    ("server_commands::store", Needs(RunCommands)),
    ("server_updates::store", Needs(InstallUpdates)),
    ("server_update_refreshes::update", Needs(InstallUpdates)),
    ("server_terminals::show", Needs(RunCommands)),
    ("security_reports::index", Needs(ReadSecurity)),
    ("security_reports::store", Needs(ReadSecurity)),
    ("server_security_checks::index", Needs(ReadSecurity)),
    ("server_security_checks::store", Needs(ReadSecurity)),
    (
        "server_security_exceptions::store",
        NeedsAny(&[ManageFirewall, ManageSshAccess]),
    ),
    (
        "server_security_exceptions::destroy",
        NeedsAny(&[ManageFirewall, ManageSshAccess]),
    ),
    ("server_firewalls::index", NeedsAny(&[ReadSecurity, ManageFirewall])),
    ("server_firewalls::update", Needs(ManageFirewall)),
    ("server_firewall_rules::store", Needs(ManageFirewall)),
    ("server_firewall_rules::destroy", Needs(ManageFirewall)),
    ("server_ssh_accesses::index", NeedsAny(&[ReadSecurity, ManageSshAccess])),
    ("server_ssh_accesses::update", Needs(ManageSshAccess)),
    ("server_ssh_keys::store", Needs(ManageSshAccess)),
    ("server_ssh_keys::destroy", Needs(ManageSshAccess)),
    ("server_ssh_bans::store", Needs(ManageSshAccess)),
    ("server_ssh_bans::destroy", Needs(ManageSshAccess)),
    ("server_fail2ban::store", Needs(ManageSshAccess)),
    ("server_maintenances::store", Needs(ManageMaintenance)),
    ("server_maintenances::destroy", Needs(ManageMaintenance)),
    ("server_groups::index", NeedsAny(&[ManageGroups, ManageMaintenance])),
    ("server_groups::edit", NeedsAny(&[ManageGroups, ManageMaintenance])),
    ("server_groups::create", Needs(ManageGroups)),
    ("server_groups::store", Needs(ManageGroups)),
    ("server_groups::update", Needs(ManageGroups)),
    ("server_groups::destroy", Needs(ManageGroups)),
    ("server_group_maintenances::store", Needs(ManageMaintenance)),
    ("server_group_maintenances::destroy", Needs(ManageMaintenance)),
    ("fleet::show", Needs(RunCommands)),
    ("scheduled_commands::index", Needs(ScheduleCommands)),
    ("scheduled_commands::create", Needs(ScheduleCommands)),
    ("scheduled_commands::store", Needs(ScheduleCommands)),
    ("scheduled_commands::edit", Needs(ScheduleCommands)),
    ("scheduled_commands::update", Needs(ScheduleCommands)),
    ("scheduled_commands::destroy", Needs(ScheduleCommands)),
    ("scheduled_command_runs::store", Needs(ScheduleCommands)),
    ("analytics::index", Open),
    ("problems::index", Open),
    ("problems::update", Needs(AcknowledgeProblems)),
    ("monitors::index", Open),
    ("monitors::show", Open),
    ("monitors::create", Needs(ManageMonitors)),
    ("monitors::store", Needs(ManageMonitors)),
    ("monitors::edit", Needs(ManageMonitors)),
    ("monitors::update", Needs(ManageMonitors)),
    ("monitors::destroy", Needs(ManageMonitors)),
    ("monitor_checks::store", Needs(ManageMonitors)),
    ("alert_rules::index", Needs(ManageAlertRules)),
    ("alert_rules::create", Needs(ManageAlertRules)),
    ("alert_rules::store", Needs(ManageAlertRules)),
    ("alert_rules::edit", Needs(ManageAlertRules)),
    ("alert_rules::update", Needs(ManageAlertRules)),
    ("alert_rules::destroy", Needs(ManageAlertRules)),
    ("custom_metrics::index", Needs(ManageCustomMetrics)),
    ("custom_metrics::create", Needs(ManageCustomMetrics)),
    ("custom_metrics::store", Needs(ManageCustomMetrics)),
    ("custom_metrics::edit", Needs(ManageCustomMetrics)),
    ("custom_metrics::update", Needs(ManageCustomMetrics)),
    ("custom_metrics::destroy", Needs(ManageCustomMetrics)),
    ("channels::index", Needs(ManageChannels)),
    ("channels::store", Needs(ManageChannels)),
    ("channels::update", Needs(ManageChannels)),
    ("channels::destroy", Needs(ManageChannels)),
    ("channel_tests::store", Needs(ManageChannels)),
    ("users::index", Needs(ManageUsers)),
    ("users::store", Needs(ManageUsers)),
    ("users::update", Needs(ManageUsers)),
    ("users::destroy", Needs(ManageUsers)),
    ("user_devices::destroy", Needs(ManageUsers)),
    ("user_links::store", Needs(ManageUsers)),
    ("access_rules::edit", Needs(ManageUsers)),
    ("access_rules::update", Needs(ManageUsers)),
    ("mail_settings::edit", AdminOnly),
    ("mail_settings::update", AdminOnly),
    ("mail_settings::destroy", AdminOnly),
    ("mail_tests::store", AdminOnly),
    ("panel_updates::update", AdminOnly),
    ("panel_update_checks::store", AdminOnly),
    ("access_events::index", Needs(ManageUsers)),
    ("roles::index", Needs(ManageRoles)),
    ("roles::create", Needs(ManageRoles)),
    ("roles::store", Needs(ManageRoles)),
    ("roles::edit", Needs(ManageRoles)),
    ("roles::update", Needs(ManageRoles)),
    ("roles::destroy", Needs(ManageRoles)),
    ("accounts::edit", Open),
    ("accounts::update", Open),
    ("account_sign_ins::index", Open),
    ("account_sign_ins::update", Open),
    ("account_passkey_challenges::store", Open),
    ("account_passkeys::store", Open),
    ("account_passkeys::update", Open),
    ("account_passkeys::destroy", Open),
    ("sign_in_requirements::show", Open),
    ("confirmations::create", Open),
    ("confirmations::store", Open),
    ("confirmation_challenges::store", Open),
    ("passkey_confirmations::store", Open),
    ("account_devices::index", Open),
    ("account_devices::destroy", Open),
    ("account_passwords::update", Open),
    ("two_factor::store", Open),
    ("two_factor::update", Open),
    ("two_factor::destroy", Open),
    ("two_factor_recovery_codes::store", Open),
    ("api_docs::index", Open),
    ("openapi_documents::show", Open),
    ("api_tokens::index", Open),
    ("api_tokens::store", Open),
    ("api_tokens::destroy", Open),
    ("sessions::destroy", Open),
    ("api::me::show", Open),
    ("api::overview::show", Open),
    ("api::metrics::index", Open),
    ("api::histories::index", Open),
    ("api::api_server_groups::index", Open),
    ("api::api_problems::index", Open),
    ("api::api_problems::show", Open),
    ("api::api_servers::index", Open),
    ("api::api_servers::show", Open),
    ("api::server_history::show", Open),
    ("api::server_samples::index", Open),
    ("api::api_monitors::index", Open),
    ("api::api_monitors::show", Open),
    ("api::monitor_history::show", Open),
    ("api::monitor_samples::index", Open),
    ("api::api_server_services::index", Open),
    ("api::api_server_containers::index", Open),
    ("api::api_server_processes::index", Open),
    ("api::commands::index", Needs(ReadCommandHistory)),
    ("api::api_scheduled_commands::index", Needs(ScheduleCommands)),
    ("api::api_alert_rules::index", Needs(ManageAlertRules)),
    ("api::api_custom_metrics::index", Needs(ManageCustomMetrics)),
    ("api::api_channels::index", Needs(ManageChannels)),
    ("api::api_users::index", Needs(ManageUsers)),
    ("api::server_service_logs::show", Needs(ReadLogs)),
    ("api::server_container_logs::show", Needs(ReadLogs)),
];

/// Opens a route to the roles that allow it, and only on what these roles can see.
#[middleware]
pub async fn authorize(rights: Rights, request: Request, next: Next) -> laravel::Result<Response> {
    let route = request.current_route().or_abort(404)?;

    if let Some(missing) = refusal(&rights, route_name(route.handler())) {
        laravel::abort!(403, "{missing}");
    }

    if rights.is_limited() {
        for (name, value) in route.params() {
            if !is_within_reach(&rights, name, value).await? {
                laravel::abort!(404);
            }
        }
    }

    Ok(next.run(request).await)
}

/// The name of a route in `ROUTES`, from the path of its handler.
pub fn route_name(handler: &str) -> &str {
    handler
        .split_once("::http::handlers::")
        .map_or(handler, |(_, name)| name)
}

/// Why this role cannot use the route, or None when it can.
fn refusal(rights: &Rights, route: &str) -> Option<String> {
    let requirement = ROUTES.iter().find(|(name, _)| *name == route);

    match requirement {
        _ if rights.is_admin() => None,
        None | Some((_, AdminOnly)) => Some("Cette page est réservée aux administrateurs.".to_owned()),
        Some((_, Open)) => None,
        Some((_, Needs(permission))) => rights.refusal(&[*permission]),
        Some((_, NeedsAny(permissions))) => rights.refusal(permissions),
    }
}

/// Whether the full access of a token opens something to this role, besides the state of the servers.
pub fn has_full_api_access(rights: &Rights) -> bool {
    ROUTES
        .iter()
        .filter(|(name, _)| name.starts_with("api::"))
        .any(|(_, requirement)| matches!(requirement, Needs(permission) if rights.can(*permission)))
}

/// Whether a limited role may see the record that a parameter of the route names. A parameter that
/// is not known here never is.
async fn is_within_reach(rights: &Rights, parameter: &str, value: &str) -> laravel::Result<bool> {
    let Ok(id) = value.parse::<i64>() else {
        return Ok(false);
    };

    match parameter {
        "server" => rights.reaches_server(Some(id)).await,
        "server_group" => Ok(rights.reaches_group(Some(id))),
        "monitor" => {
            Monitor::query()
                .filter(Monitor::id.eq(id))
                .filter(rights.monitors())
                .exists()
                .await
        }
        "problem" => {
            Problem::query()
                .filter(Problem::id.eq(id))
                .filter(rights.problems())
                .exists()
                .await
        }
        "alert_rule" => {
            AlertRule::query()
                .filter(AlertRule::id.eq(id))
                .filter(rights.alert_rules())
                .exists()
                .await
        }
        "scheduled_command" => {
            ScheduledCommand::query()
                .filter(ScheduledCommand::id.eq(id))
                .filter(rights.scheduled_commands())
                .exists()
                .await
        }
        "custom_metric" => {
            CustomMetric::query()
                .filter(CustomMetric::id.eq(id))
                .filter(rights.custom_metrics())
                .exists()
                .await
        }
        // The handler only finds the tokens and the passkeys of the account itself.
        "api_token" | "passkey" => Ok(true),
        // The handler checks whose dashboard it is, and only draws the servers of the role.
        "dashboard" | "dashboard_panel" => Ok(true),
        _ => Ok(false),
    }
}
