use laravel::model::{BelongsTo, Faker, IntoCreate, create, factory, model};
use laravel::prelude::*;
use laravel::time::Timestamp;

use crate::models::{Connection, Server};

/// What the panel knows of the agent of a server. A server reached over SSH may have one too, while
/// its install link waits to be used.
#[model]
pub struct ServerAgent {
    pub id: i64,
    pub server_id: i64,
    /// None when the agent was never installed, or once its key is revoked.
    #[serde(skip)]
    pub key_hash: Option<String>,
    pub version: Option<String>,
    pub contacted_at: Option<Timestamp>,
    /// Whether its server accepts a signed version from the panel. Decided on the server.
    pub takes_updates: bool,
    /// The version it was last asked to install, until it runs the one of the panel.
    pub update_version: Option<String>,
    /// When it was asked to.
    pub update_requested_at: Option<Timestamp>,
    /// When it downloaded that version. It is only given once by request.
    pub update_sent_at: Option<Timestamp>,
    /// Opens the install script and is exchanged, once, for a key.
    #[serde(skip)]
    pub install_token: Option<String>,
    /// How the server will be connected once the script has run.
    pub install_connection: Option<Connection>,
    pub install_expires_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub server: BelongsTo<Server>,
}

impl ServerAgent {
    /// How long an agent may stay silent before its server is said to be offline.
    pub const MAX_SILENCE_SECONDS: i64 = 180;

    pub async fn of(server_id: i64) -> laravel::Result<Option<Self>> {
        Self::query().filter(Self::server_id.eq(server_id)).first().await
    }

    pub fn is_silent(&self) -> bool {
        let oldest = laravel::now().timestamp() - Self::MAX_SILENCE_SECONDS.seconds();

        self.contacted_at.is_none_or(|contacted_at| contacted_at < oldest)
    }

    /// The install token, while it can be used.
    pub fn open_install_token(&self) -> Option<&str> {
        let expires_at = self.install_expires_at?;

        self.install_token
            .as_deref()
            .filter(|_| expires_at > laravel::now().timestamp())
    }
}

#[factory(ServerAgent)]
pub struct ServerAgentFactory;

impl ServerAgentFactory {
    /// The agent of a server that gave news a moment ago.
    fn definition(_fake: &mut Faker) -> impl IntoCreate<ServerAgent> {
        create!(ServerAgent {
            server: Server::factory().by_agent(),
            version: "1",
            contacted_at: laravel::now(),
            takes_updates: false,
        })
    }
}
