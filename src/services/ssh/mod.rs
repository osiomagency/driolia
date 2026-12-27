mod keys;
mod russh_connector;
mod shell;

use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc::UnboundedSender;

use crate::models::Server;

pub use keys::{KeyPair, generate_key_pair};
pub use russh_connector::RusshConnector;
pub(in crate::services) use russh_connector::{Stream, Transcript};
pub use shell::{Shell, ShellInput, ShellOpener, ShellOutput, ShellSize};

/// Runs commands on servers. Resolve it with `laravel::resolve::<dyn ServerConnector>()`
/// or take `Inject<dyn ServerConnector>` in a handler; tests swap in a `FakeServerConnector`.
#[async_trait]
pub trait ServerConnector: Send + Sync {
    /// Run a command on a server and wait for it to finish.
    ///
    /// The output is sent to `output` as it arrives. The configured command timeout applies when
    /// `timeout` is None.
    async fn run(
        &self,
        server: &Server,
        command: &str,
        output: Option<UnboundedSender<String>>,
        timeout: Option<Duration>,
    ) -> Result<CommandResult, ServerConnectionError>;
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CommandResult {
    pub output: String,
    pub exit_code: Option<i64>,
    pub timed_out: bool,
    pub duration_ms: i64,
}

impl CommandResult {
    pub fn new(output: impl Into<String>, exit_code: i64) -> Self {
        Self {
            output: output.into(),
            exit_code: Some(exit_code),
            ..Self::default()
        }
    }

    pub fn is_successful(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }
}

/// The panel could not reach a server, or the server refused it.
/// The message is written, in French, for the person using the panel.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum ServerConnectionError {
    #[error("{0}")]
    Failed(String),
    /// The server answered with a different identity than the one first recorded.
    #[error("{0}")]
    HostKeyMismatch(String),
    /// The agent of the server was there a moment ago, but this command got no answer. That is not enough to say
    /// that the server is down.
    #[error("{0}")]
    NoAnswer(String),
}
