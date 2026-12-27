//! Servers connected by an agent: a shell script that calls the panel, which therefore needs no open port on them.
//!
//! With full access the agent asks for work over and over (`jobs`) and runs it as root. With the metrics only, it
//! sends what its own copy of the probe prints and runs no command of the panel. Both are offered the new versions of
//! themselves (`update`), which their server only installs when they are signed by the authors of Driolia.

mod connector;
mod files;
pub mod install;
pub mod jobs;
pub mod keys;
pub mod update;

use laravel::db;
use laravel::model::update;
use laravel::prelude::*;
use laravel::time::Timestamp;

use crate::models::{Connection, Server, ServerAgent};
use crate::support::format;

pub use connector::AgentConnector;
pub use files::{RELEASE_KEY, RELEASE_SIGNATURE, VERSION, installer, release, signed_release};

/// How precisely the last contact is known, in seconds.
const CONTACT_PRECISION_SECONDS: i64 = 20;

/// What an agent says of itself with each call.
#[derive(Clone, Copy, Debug, Default)]
pub struct Greeting<'a> {
    pub version: Option<&'a str>,
    /// Whether its server accepts the signed updates.
    pub takes_updates: bool,
}

/// Why nothing can be asked to the agent of this server, or None when it gave news lately.
pub async fn silence(server: &Server) -> laravel::Result<Option<String>> {
    let name = &server.name;
    let Some(agent) = ServerAgent::of(server.id).await? else {
        return Ok(Some(format!("L'agent de {name} n'est pas installé.")));
    };

    if agent.key_hash.is_none() {
        return Ok(Some(if agent.version.is_some() {
            format!("La clé de l'agent de {name} est révoquée. Relance la commande d'installation sur le serveur.")
        } else {
            format!("L'agent de {name} n'est pas encore installé. Lance la commande d'installation sur le serveur.")
        }));
    }

    Ok(match agent.contacted_at {
        None => Some(format!("L'agent de {name} n'a pas encore contacté le panel.")),
        Some(contacted_at) if agent.is_silent() => Some(format!(
            "L'agent de {name} ne donne plus de nouvelles, dernier contact {}.",
            format::ago(contacted_at)
        )),
        Some(_) => None,
    })
}

/// Remember that the agent gave news, unless it just did: an agent that works calls several times a second.
pub async fn contact(agent: &ServerAgent, greeting: Greeting<'_>) -> laravel::Result<()> {
    let now = laravel::now().timestamp();
    let takes_updates = greeting.takes_updates;
    let version = greeting.version.filter(|version| {
        (1..=20).contains(&version.len()) && version.bytes().all(|byte| byte.is_ascii_digit() || byte == b'.')
    });
    let is_known = agent.version.as_deref() == version
        && agent.takes_updates == takes_updates
        && agent
            .contacted_at
            .is_some_and(|contacted_at| contacted_at > now - CONTACT_PRECISION_SECONDS.seconds());

    if is_known {
        return Ok(());
    }

    update!(ServerAgent::query().filter(ServerAgent::id.eq(agent.id)) {
        contacted_at: now,
        version,
        takes_updates,
    })
    .await?;

    if agent.update_requested_at.is_some() && version == Some(VERSION) {
        update::forget(agent).await?;
    }

    Ok(())
}

/// Cut the agent off at once: its key opens nothing any more and what was meant for it is forgotten.
pub async fn revoke(server: &Server) -> laravel::Result<()> {
    db::transaction(async |_| {
        update!(ServerAgent::query().filter(ServerAgent::server_id.eq(server.id)) {
            key_hash: None::<String>,
            install_token: None::<String>,
            install_connection: None::<Connection>,
            install_expires_at: None::<Timestamp>,
        })
        .await?;

        jobs::forget_all(server.id).await
    })
    .await
}
