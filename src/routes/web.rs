use laravel::auth::{Authenticate, RedirectIfAuthenticated};
use laravel::http::middleware::{LimitBody, PreventRequestForgery, Throttle, Timeout};
use laravel::prelude::*;
use laravel::routing::{Action, resource};

use crate::http::handlers::agent::{agent_installs, agent_jobs, agent_releases, agent_reports, agent_sessions};
use crate::http::handlers::{
    access_events, access_rules, account_devices, account_passkey_challenges, account_passkeys, account_passwords,
    account_sign_ins, accounts, agent_updates, alert_rules, analytics, api_docs, api_tokens, channel_tests, channels,
    confirmation_challenges, confirmations, connect, custom_metrics, dashboard_copies, dashboard_layouts,
    dashboard_panel_copies, dashboard_panel_previews, dashboard_panel_scopes, dashboard_panels, dashboard_scopes,
    dashboards, fleet, mail_settings, mail_tests, monitor_checks, monitors, openapi_documents, panel_update_checks,
    panel_updates, passkey_confirmations, passkey_session_challenges, passkey_sessions, passwords, problems,
    recovery_sessions, registrations, roles, scheduled_command_runs, scheduled_commands, security_reports,
    server_agent_updates, server_agents, server_checks, server_commands, server_connections, server_containers,
    server_fail2ban, server_firewall_rules, server_firewalls, server_group_maintenances, server_groups,
    server_host_keys, server_inventories, server_maintenances, server_metric_exports, server_processes, server_reboots,
    server_security_checks, server_security_exceptions, server_services, server_ssh_accesses, server_ssh_bans,
    server_ssh_keys, server_terminals, server_update_refreshes, server_updates, servers, sessions,
    sign_in_requirements, social_logins, two_factor, two_factor_challenges, two_factor_recovery_codes, user_devices,
    user_links, users,
};
use crate::http::middleware::{
    authorize, confirm_identity, ensure_may_claim, ensure_panel_access, ensure_sign_in_level, identify_agent,
    limit_code_guesses, limit_password_guesses, share_layout,
};

/// Twice what an agent ever sends at once, see `agent.sh`.
const MAX_AGENT_BODY_BYTES: usize = 1_000_000;

pub fn routes(route: &mut Router) {
    route.middleware(RedirectIfAuthenticated).group(|route| {
        route.get("/login", sessions::create);
        route
            .get("/register", registrations::create)
            .middleware(ensure_may_claim);
        route.get("/forgot-password", passwords::create);
        route.get("/reset-password/{token}", passwords::edit);
        route.get("/two-factor-challenge", two_factor_challenges::create);
        route.get("/login/recovery", recovery_sessions::create);

        let sign_in_throttle = || Throttle::per_minute(20).bucket("sign-in");

        // Outside of the throttle, so that the access log counts what it refuses as well.
        route
            .post("/login", sessions::store)
            .middleware((limit_password_guesses, sign_in_throttle()));
        route
            .post("/login/recovery", recovery_sessions::store)
            .middleware((limit_password_guesses, sign_in_throttle()));
        route
            .post("/two-factor-challenge", two_factor_challenges::store)
            .middleware((limit_code_guesses, sign_in_throttle()));

        route.middleware(sign_in_throttle()).group(|route| {
            route.get("/auth/{provider}/redirect", social_logins::redirect);
            route.get("/auth/{provider}/callback", social_logins::callback);
            route.post("/login/passkey", passkey_sessions::store);
            route
                .post("/register", registrations::store)
                .middleware(ensure_may_claim);
            route.post("/reset-password", passwords::update);
        });

        route
            .post("/forgot-password", passwords::store)
            .middleware(Throttle::per_minute(5).bucket("forgot-password"));

        // Asked by the sign-in page each time it opens.
        route
            .post("/login/passkey/challenge", passkey_session_challenges::store)
            .middleware(Throttle::per_minute(40).bucket("passkey-challenge"));
    });

    // What each of these routes asks of the role of the account is listed in src/http/middleware/permissions.rs.
    // A route that is missing there is only open to the administrators. What asks for a new proof of who
    // they are first is listed in src/http/middleware/identity.rs.
    route
        .middleware((
            Authenticate,
            ensure_panel_access,
            ensure_sign_in_level,
            share_layout,
            authorize,
            confirm_identity,
        ))
        .group(|route| {
            route.get("/", servers::index);
            route.get("/servers/{server}", servers::show);

            route.prefix("/servers/{server}").group(|route| {
                route.post("/check", server_checks::store);
                route.get("/processes", server_processes::index);
                route.get("/services", server_services::index);
                route.get("/containers", server_containers::index);
                route.get("/metrics/export", server_metric_exports::show);
                route.post("/inventory", server_inventories::store);
            });

            // Every account makes its own. The handlers only let those of the others be looked at, once shared.
            resource!(dashboards);
            route.prefix("/dashboards/{dashboard}").group(|route| {
                route.post("/copy", dashboard_copies::store);
                route.put("/layout", dashboard_layouts::update);
                route.put("/scope", dashboard_scopes::update);
                route.put("/panel-scopes", dashboard_panel_scopes::update);
                route.get("/panels/create", dashboard_panels::create);
                route.post("/panels/preview", dashboard_panel_previews::store);
                route.post("/panels", dashboard_panels::store);
                route.get("/panels/{dashboard_panel}/edit", dashboard_panels::edit);
                route.put("/panels/{dashboard_panel}", dashboard_panels::update);
                route.delete("/panels/{dashboard_panel}", dashboard_panels::destroy);
                route.post("/panels/{dashboard_panel}/copy", dashboard_panel_copies::store);
            });

            route.get("/analytics", analytics::index);
            route.get("/problems", problems::index);
            route.get("/monitors", monitors::index);
            route.get("/monitors/{monitor}", monitors::show);

            route.get("/account", accounts::edit);
            route.put("/account", accounts::update);
            route.get("/account/sign-in", account_sign_ins::index);
            route.put("/account/sign-in", account_sign_ins::update);
            route.get("/sign-in-requirement", sign_in_requirements::show);
            route.get("/confirm", confirmations::create);
            route.get("/account/devices", account_devices::index);
            route.delete("/account/devices", account_devices::destroy);
            route
                .middleware(Throttle::per_minute(10).bucket("account-password"))
                .group(|route| {
                    route.put("/account/password", account_passwords::update);
                    route.post("/account/two-factor", two_factor::store);
                    route.put("/account/two-factor", two_factor::update);
                    route.delete("/account/two-factor", two_factor::destroy);
                    route.post("/account/two-factor/recovery-codes", two_factor_recovery_codes::store);
                });
            route
                .middleware(Throttle::per_minute(20).bucket("passkeys"))
                .group(|route| {
                    route.post("/confirm", confirmations::store);
                    route.post("/confirm/passkey/challenge", confirmation_challenges::store);
                    route.post("/confirm/passkey", passkey_confirmations::store);
                    route.post("/account/passkeys/challenge", account_passkey_challenges::store);
                    route.post("/account/passkeys", account_passkeys::store);
                    route.put("/account/passkeys/{passkey}", account_passkeys::update);
                    route.delete("/account/passkeys/{passkey}", account_passkeys::destroy);
                });

            resource!(api_tokens);
            route.get("/api-docs", api_docs::index);
            route.get("/api-docs/openapi.json", openapi_documents::show);

            // Everything an account that can only look must not reach.
            route.group(|route| {
                resource!(servers).except([Action::Index, Action::Show, Action::Edit]);

                route.prefix("/servers/{server}").group(|route| {
                    route.delete("/host-key", server_host_keys::destroy);
                    route.get("/agent", server_agents::show);
                    route.post("/agent", server_agents::store);
                    route.delete("/agent", server_agents::destroy);
                    route.get("/agent/update", server_agent_updates::show);
                    route.post("/agent/update", server_agent_updates::store);
                    route.put("/connection", server_connections::update);
                    route.post("/reboot", server_reboots::store);
                    route.post("/commands", server_commands::store);
                    route.post("/updates", server_updates::store);
                    route.put("/update-refresh", server_update_refreshes::update);
                    route.post("/services", server_services::store);
                    route.get("/services/logs", server_services::show);
                    route.post("/containers", server_containers::store);
                    route.get("/containers/logs", server_containers::show);
                    route.post("/maintenance", server_maintenances::store);
                    route.delete("/maintenance", server_maintenances::destroy);

                    route.get("/terminal", server_terminals::show);

                    route.get("/security", server_security_checks::index);
                    route.post("/security", server_security_checks::store);
                    route.post("/security/exceptions", server_security_exceptions::store);
                    route.delete("/security/exceptions", server_security_exceptions::destroy);

                    route.get("/firewall", server_firewalls::index);
                    // As long as apt may take: it also installs ufw.
                    route
                        .put("/firewall", server_firewalls::update)
                        .middleware(Timeout::after(12.minutes()));

                    route.get("/ssh", server_ssh_accesses::index);
                    // The panel may take 45 seconds to learn that a change has cut it off.
                    route.middleware(Timeout::after(2.minutes())).group(|route| {
                        route.post("/firewall/rules", server_firewall_rules::store);
                        route.delete("/firewall/rules", server_firewall_rules::destroy);
                        route.put("/ssh", server_ssh_accesses::update);
                        route.post("/ssh/keys", server_ssh_keys::store);
                        route.delete("/ssh/keys", server_ssh_keys::destroy);
                        route.post("/ssh/bans", server_ssh_bans::store);
                        route.delete("/ssh/bans", server_ssh_bans::destroy);
                    });
                    // As long as apt may take, then the same change.
                    route
                        .post("/ssh/fail2ban", server_fail2ban::store)
                        .middleware(Timeout::after(12.minutes()));
                });

                route.post("/agent-updates", agent_updates::store);

                route.get("/security", security_reports::index);
                route.post("/security", security_reports::store);

                resource!(server_groups);
                route.post(
                    "/server-groups/{server_group}/maintenance",
                    server_group_maintenances::store,
                );
                route.delete(
                    "/server-groups/{server_group}/maintenance",
                    server_group_maintenances::destroy,
                );

                route.get("/fleet", fleet::show);
                resource!(scheduled_commands);
                route.post(
                    "/scheduled-commands/{scheduled_command}/run",
                    scheduled_command_runs::store,
                );

                resource!(problems).except([Action::Index]);
                resource!(monitors).except([Action::Index, Action::Show]);
                route.post("/monitors/{monitor}/check", monitor_checks::store);

                resource!(alert_rules);
                resource!(custom_metrics);
                resource!(channels);
                route.post("/channels/{channel}/test", channel_tests::store);

                resource!(users);
                route.post("/users/{user}/link", user_links::store);
                route.delete("/users/{user}/devices", user_devices::destroy);
                resource!(roles).except([Action::Show]);
                route.get("/access-rules", access_rules::edit);
                route.put("/access-rules", access_rules::update);
                route.get("/access-log", access_events::index);

                route.get("/settings/mail", mail_settings::edit);
                route.put("/settings/mail", mail_settings::update);
                route.delete("/settings/mail", mail_settings::destroy);
                route
                    .post("/settings/mail/test", mail_tests::store)
                    .middleware(Throttle::per_minute(10).bucket("mail-test"));
                route.put("/settings/updates", panel_updates::update);
                route
                    .post("/settings/updates/check", panel_update_checks::store)
                    .middleware(Throttle::per_minute(5).bucket("panel-updates"));
            });

            route.post("/logout", sessions::destroy);
        });

    // Called by the connect script from a server: authenticated by its one-time token.
    route
        .middleware(Throttle::per_minute(30).bucket("connect"))
        .without_middleware::<PreventRequestForgery>()
        .group(|route| {
            route.get("/connect/{server:connect_token}", connect::show);
            route.post("/connect/{server:connect_token}", connect::store);
        });

    // Called by the agents of the servers and their install script. They hold no cookie, and each
    // session opened for nothing would be a row in the database.
    route
        .prefix("/agent")
        .without_middleware::<PreventRequestForgery>()
        .without_middleware::<laravel::session::StartSession>()
        .without_middleware::<laravel::cookie::EncryptCookies>()
        .group(|route| {
            route
                .middleware(Throttle::per_minute(30).bucket("connect"))
                .group(|route| {
                    route.get("/install/{server_agent:install_token}", agent_installs::show);
                    route.post("/install/{server_agent:install_token}", agent_installs::store);
                });

            route
                .middleware((identify_agent, LimitBody::bytes(MAX_AGENT_BODY_BYTES)))
                .group(|route| {
                    route.get("/sessions", agent_sessions::show);
                    route.post("/sessions", agent_sessions::store);
                    route
                        .post("/jobs", agent_jobs::index)
                        .middleware(Timeout::after(40.seconds()));
                    route.post("/jobs/{job}", agent_jobs::update);
                    route.post("/reports/{kind}", agent_reports::store);
                    route.post("/release", agent_releases::store);
                });
        });

    route.fallback(async || laravel::abort(404));
}
