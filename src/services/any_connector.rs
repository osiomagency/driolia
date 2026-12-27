use std::time::Duration;

use async_trait::async_trait;
use laravel::container::singleton;
use tokio::sync::mpsc::UnboundedSender;

use crate::models::Server;
use crate::services::agent::AgentConnector;
use crate::services::ssh::{CommandResult, RusshConnector, ServerConnectionError, ServerConnector};

/// Reaches each server the way it is connected: over SSH or through its agent.
pub struct AnyConnector;

#[singleton(as = dyn ServerConnector)]
async fn connector() -> laravel::Result<AnyConnector> {
    Ok(AnyConnector)
}

#[async_trait]
impl ServerConnector for AnyConnector {
    async fn run(
        &self,
        server: &Server,
        command: &str,
        output: Option<UnboundedSender<String>>,
        timeout: Option<Duration>,
    ) -> Result<CommandResult, ServerConnectionError> {
        if server.connection.is_agent() {
            AgentConnector.run(server, command, output, timeout).await
        } else {
            RusshConnector.run(server, command, output, timeout).await
        }
    }
}
