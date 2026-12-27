//! The links that install an agent, and what the pages say about it.

use ::url::{Host, Url};
use laravel::db;
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::http::handlers::agent::agent_installs;
use crate::models::{Connection, Server, ServerAgent};
use crate::services::agent::update::{self, UpdateState};
use crate::services::agent::{files, jobs, keys};
use crate::services::connect_script::is_reachable_from_servers;
use crate::services::ssh;
use crate::support::posix;

/// How long an install link can be used.
const LINK_HOURS: i64 = 24;

/// What the pages about the agent of a server show, under the name `agent`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AgentState {
    pub has_key: bool,
    pub version: Option<String>,
    pub latest_version: &'static str,
    /// Whether its server accepts the signed updates.
    pub takes_updates: bool,
    pub update: UpdateState,
    pub contacted_at: Option<Timestamp>,
    pub is_silent: bool,
    /// None without a link that still works.
    pub install: Option<InstallLink>,
    pub uninstall_command: &'static str,
    /// Whether the panel is behind HTTPS, or on a private network where the agent accepts to do without.
    pub panel_is_acceptable: bool,
    pub panel_is_reachable: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct InstallLink {
    pub command: String,
    pub connection: Connection,
    pub connection_label: &'static str,
    pub expires_at: Option<Timestamp>,
}

pub async fn state(server: &Server) -> laravel::Result<AgentState> {
    let agent = ServerAgent::of(server.id).await?;
    let agent = agent.as_ref();
    let panel_url = laravel::url::to("/");
    let install = match agent.and_then(|agent| Some((agent, agent.open_install_token()?))) {
        Some((agent, token)) => {
            let connection = agent.install_connection.unwrap_or(Connection::Agent);

            Some(InstallLink {
                command: install_command(&route!(agent_installs::show, token)?),
                connection,
                connection_label: connection.label(),
                expires_at: agent.install_expires_at,
            })
        }
        None => None,
    };
    let version = agent.and_then(|agent| agent.version.clone());

    Ok(AgentState {
        has_key: agent.is_some_and(|agent| agent.key_hash.is_some()),
        takes_updates: agent.is_some_and(|agent| agent.takes_updates),
        update: agent.map(update::state).unwrap_or_default(),
        version,
        latest_version: files::VERSION,
        contacted_at: agent.and_then(|agent| agent.contacted_at),
        is_silent: agent.is_none_or(ServerAgent::is_silent),
        install,
        uninstall_command: files::UNINSTALL_COMMAND,
        panel_is_acceptable: is_acceptable(&panel_url),
        panel_is_reachable: is_reachable_from_servers(&panel_url),
    })
}

/// Create the link that installs an agent with this connection. The server stays connected as it is
/// until the link is used on it, and an earlier link stops working.
pub async fn open_link(server: &Server, connection: Connection) -> laravel::Result<()> {
    let token = laravel::str::random(48);
    let expires_at = laravel::now().timestamp() + LINK_HOURS.hours();

    match ServerAgent::of(server.id).await? {
        Some(mut agent) => {
            update!(agent {
                install_token: token,
                install_connection: connection,
                install_expires_at: expires_at,
            })
            .await?;
        }
        None => {
            create!(ServerAgent {
                server_id: server.id,
                takes_updates: false,
                install_token: token,
                install_connection: connection,
                install_expires_at: expires_at,
            })
            .await?;
        }
    }

    Ok(())
}

/// Use the link: a new key for the agent, which replaces the former one, or None when the link was
/// used in the meantime.
///
/// The SSH key of the panel is replaced too. The server may still accept the former one, and an agent
/// that only sends metrics protects nothing while the panel can come in another way.
pub async fn exchange(agent: &ServerAgent) -> laravel::Result<Option<String>> {
    let Some(token) = agent.open_install_token() else {
        return Ok(None);
    };
    let connection = agent.install_connection.unwrap_or(Connection::Agent);
    let (key, key_hash) = keys::generate(agent.id);
    let ssh_key = ssh::generate_key_pair()?;

    db::transaction(async |_| {
        let used = update!(
            ServerAgent::query()
                .filter(ServerAgent::id.eq(agent.id))
                .filter(ServerAgent::install_token.eq(token))
            {
                key_hash: &key_hash,
                version: None::<String>,
                contacted_at: None::<Timestamp>,
                takes_updates: false,
                update_version: None::<String>,
                update_requested_at: None::<Timestamp>,
                update_sent_at: None::<Timestamp>,
                install_token: None::<String>,
                install_connection: None::<Connection>,
                install_expires_at: None::<Timestamp>,
            }
        )
        .await?;

        if used == 0 {
            return Ok(false);
        }

        update!(Server::query().filter(Server::id.eq(agent.server_id)) {
            connection,
            private_key: &ssh_key.private_key,
            public_key: &ssh_key.public_key,
            connect_token: None::<String>,
            last_error: None::<String>,
        })
        .await?;
        jobs::forget_all(agent.server_id).await?;

        Ok(true)
    })
    .await
    .map(|is_used| is_used.then_some(key))
}

/// To paste on the server, as root.
fn install_command(script_url: &str) -> String {
    format!("curl -fsSL {} | sh", posix::quote(script_url))
}

/// The same rule as in `agent.sh`, which has the last word: no clear text outside a private network.
pub fn is_acceptable(panel_url: &str) -> bool {
    let Ok(url) = Url::parse(panel_url) else {
        return false;
    };

    match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(Host::Domain(domain))) => domain == "localhost",
        ("http", Some(Host::Ipv4(address))) => address.is_loopback() || address.is_private(),
        ("http", Some(Host::Ipv6(address))) => address.is_loopback(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::is_acceptable;

    #[test]
    fn clear_text_is_only_accepted_on_a_private_network() {
        for url in [
            "https://panel.example.com",
            "http://localhost:8010",
            "http://127.0.0.1",
            "http://192.168.1.4:8000",
            "http://172.20.0.2",
            "http://[::1]:8000",
        ] {
            assert!(is_acceptable(url), "{url}");
        }

        for url in [
            "",
            "http://panel.example.com",
            "http://203.0.113.10",
            "http://172.32.0.1",
            "http://10.evil.example.com",
            "ftp://localhost",
        ] {
            assert!(!is_acceptable(url), "{url}");
        }
    }
}
