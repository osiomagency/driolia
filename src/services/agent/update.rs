//! The new versions offered to the agents, by themselves or when somebody asks.
//!
//! The panel answers the next call with 202, the agent downloads `signed_release()` once, and its server decides:
//! see « Mise à jour » in `agent.sh`. Nothing here can make a server run something the authors did not sign.

use laravel::model::update;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::models::{Connection, PanelUpdates, Server, ServerAgent};
use crate::services::agent::{Greeting, VERSION, signed_release};
use crate::support::rights::Rights;

/// An agent reports every minute: past this time, it will not come for its update.
const REQUEST_MINUTES: i64 = 10;

/// More than `agent.sh` takes to install a version, try it and put the former one back.
const INSTALL_MINUTES: i64 = 6;

/// How many agents are updated at the same time on their own, once the version has proved to work.
const WAVE: usize = 20;

/// A version that failed on that many servers, and works on none, is not tried on the others.
const MAX_FAILURES: usize = 3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    /// Up to date, or too silent to tell.
    #[default]
    Nothing,
    /// Its server takes no update from the panel: the install command must be run again.
    ByHand,
    Available,
    Running,
    Failed,
}

/// How many agents a button can update at once.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct FleetUpdates {
    pub available: usize,
    pub running: usize,
}

pub fn state(agent: &ServerAgent) -> UpdateState {
    if !is_older(agent.version.as_deref()) {
        return UpdateState::Nothing;
    }

    let requested_at = agent
        .update_requested_at
        .filter(|_| agent.update_version.as_deref() == Some(VERSION));

    if let Some(requested_at) = requested_at {
        let is_running = match agent.update_sent_at {
            Some(sent_at) => is_within(sent_at, INSTALL_MINUTES),
            None => is_within(requested_at, REQUEST_MINUTES),
        };

        if is_running {
            return UpdateState::Running;
        }
    }

    if agent.key_hash.is_none() || agent.is_silent() {
        UpdateState::Nothing
    } else if !agent.takes_updates {
        UpdateState::ByHand
    } else if requested_at.is_some() && agent.update_sent_at.is_some() {
        UpdateState::Failed
    } else {
        UpdateState::Available
    }
}

/// Ask for the update of this agent. False when there is nothing to update from here.
pub async fn request(agent: &ServerAgent) -> laravel::Result<bool> {
    if !is_offered(agent) {
        return Ok(false);
    }

    update!(ServerAgent::query().filter(ServerAgent::id.eq(agent.id)) {
        update_version: VERSION,
        update_requested_at: laravel::now().timestamp(),
        update_sent_at: None::<Timestamp>,
    })
    .await?;

    Ok(true)
}

/// Update the agents on their own, unless the setting says otherwise: one server first, the others once it works there.
/// A server where it failed waits for somebody. Tells how many agents were asked.
pub async fn request_due() -> laravel::Result<usize> {
    if PanelUpdates::current()
        .await?
        .is_some_and(|updates| !updates.updates_agents)
    {
        return Ok(0);
    }

    let mut count = 0;

    // Each kind of access runs code of its own.
    for connection in [Connection::Agent, Connection::MetricsAgent] {
        let servers = Server::query().filter(Server::connection.eq(connection)).get().await?;
        let agents = agents_of(&servers).await?;
        let in_state = |wanted| agents.iter().filter(move |agent| state(agent) == wanted);
        let works = agents.iter().any(|agent| agent.version.as_deref() == Some(VERSION));
        let limit = if works {
            WAVE
        } else {
            usize::from(in_state(UpdateState::Failed).count() < MAX_FAILURES)
        };
        let room = limit.saturating_sub(in_state(UpdateState::Running).count());

        for agent in in_state(UpdateState::Available).take(room) {
            count += usize::from(request(agent).await?);
        }
    }

    Ok(count)
}

/// Ask for the update of every agent within reach of the role. Tells how many there are.
pub async fn request_all(rights: &Rights) -> laravel::Result<usize> {
    let mut count = 0;

    for agent in agents(rights).await? {
        count += usize::from(request(&agent).await?);
    }

    Ok(count)
}

pub async fn fleet(rights: &Rights) -> laravel::Result<FleetUpdates> {
    let agents = agents(rights).await?;

    Ok(FleetUpdates {
        available: agents.iter().filter(|agent| is_offered(agent)).count(),
        running: agents
            .iter()
            .filter(|agent| state(agent) == UpdateState::Running)
            .count(),
    })
}

/// Whether the agent that says this should come for its update.
pub fn awaits(agent: &ServerAgent, greeting: Greeting<'_>) -> bool {
    greeting.takes_updates
        && is_older(greeting.version)
        && agent.update_sent_at.is_none()
        && agent.update_version.as_deref() == Some(VERSION)
        && agent
            .update_requested_at
            .is_some_and(|requested_at| is_within(requested_at, REQUEST_MINUTES))
}

/// The new version, once for each request: a version that does not work is not tried again and again.
pub async fn take(agent: &ServerAgent) -> laravel::Result<Option<String>> {
    let oldest = laravel::now().timestamp() - REQUEST_MINUTES.minutes();
    let taken = update!(
        ServerAgent::query()
            .filter(ServerAgent::id.eq(agent.id))
            .filter(ServerAgent::takes_updates.eq(true))
            .filter(ServerAgent::update_version.eq(VERSION))
            .filter(ServerAgent::update_requested_at.gt(oldest))
            .filter(ServerAgent::update_sent_at.is_null())
        {
            update_sent_at: laravel::now().timestamp(),
        }
    )
    .await?;

    Ok((taken > 0).then(signed_release))
}

/// The agent runs the version of the panel.
pub(super) async fn forget(agent: &ServerAgent) -> laravel::Result<()> {
    update!(ServerAgent::query().filter(ServerAgent::id.eq(agent.id)) {
        update_version: None::<String>,
        update_requested_at: None::<Timestamp>,
        update_sent_at: None::<Timestamp>,
    })
    .await?;

    Ok(())
}

async fn agents(rights: &Rights) -> laravel::Result<Vec<ServerAgent>> {
    let servers = Server::query()
        .filter(rights.servers())
        .filter(Server::connection.is_in([Connection::Agent, Connection::MetricsAgent]))
        .get()
        .await?;

    agents_of(&servers).await
}

async fn agents_of(servers: &[Server]) -> laravel::Result<Vec<ServerAgent>> {
    ServerAgent::query()
        .filter(ServerAgent::server_id.is_in(servers.iter().map(|server| server.id)))
        .get()
        .await
}

fn is_offered(agent: &ServerAgent) -> bool {
    matches!(state(agent), UpdateState::Available | UpdateState::Failed)
}

fn is_older(version: Option<&str>) -> bool {
    let number = |version: &str| version.parse::<u32>().unwrap_or(0);

    version.is_some_and(|version| number(version) < number(VERSION))
}

fn is_within(moment: Timestamp, minutes: i64) -> bool {
    moment > laravel::now().timestamp() - minutes.minutes()
}
