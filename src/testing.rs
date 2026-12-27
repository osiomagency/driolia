use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use laravel::Application;
use laravel::foundation::ApplicationBuilder;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::models::Server;
use crate::services::identity::Confirmation;
use crate::services::ssh::{
    CommandResult, ServerConnectionError, ServerConnector, Shell, ShellInput, ShellOpener, ShellOutput, ShellSize,
};

/// Create a fresh application for tests, reading `.env.testing` or `.env` with the overrides below.
pub fn create() -> Application {
    configure().create()
}

/// An application that asks for a new proof before what is sensitive, as the panel does. The others take
/// it as given, so that a test of the firewall is about the firewall.
pub fn create_asking_to_confirm() -> Application {
    configure()
        .with_services(|app| {
            app.instance(Confirmation::Asked);
        })
        .create()
}

pub fn configure() -> ApplicationBuilder {
    crate::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_NAME", "Driolia"),
            ("APP_ENV", "testing"),
            ("APP_DEBUG", "true"),
            ("APP_LOCALE", "fr"),
            ("APP_URL", "http://localhost:8000"),
            ("BCRYPT_ROUNDS", "4"),
            ("BROADCAST_CONNECTION", "discard"),
            ("CACHE_STORE", "memory"),
            ("FEATURE_STORE", "memory"),
            ("MAIL_MAILER", "log"),
            ("OTEL_SDK_DISABLED", "true"),
            ("PANEL_ALLOWED_EMAILS", ""),
            ("QUEUE_CONNECTION", "sync"),
            ("SEARCH_ENGINE", "database"),
            ("SESSION_DRIVER", "memory"),
            ("SMS_SENDER", "log"),
            ("WORKFLOW_STORE", "memory"),
        ])
        .with_services(|app| {
            app.instance(Confirmation::Given);
        })
        .refresh_database()
}

/// Stands in for SSH: records the commands and answers with scripted results.
///
/// `let ssh = fake_ssh(&app); ssh.respond_to("df -h", CommandResult::new("…", 0));`
#[derive(Default)]
pub struct FakeServerConnector {
    commands: Mutex<Vec<String>>,
    responses: Mutex<Vec<(String, Result<CommandResult, ServerConnectionError>)>>,
}

pub fn fake_ssh(app: &Application) -> Arc<FakeServerConnector> {
    let connector = Arc::new(FakeServerConnector::default());

    app.swap_as(Arc::clone(&connector) as Arc<dyn ServerConnector>);

    connector
}

impl FakeServerConnector {
    /// Answer every command containing the needle with this result. The first match wins.
    pub fn respond_to(&self, needle: &str, result: CommandResult) -> &Self {
        self.responses.lock().unwrap().push((needle.to_owned(), Ok(result)));

        self
    }

    pub fn fail_on(&self, needle: &str, error: ServerConnectionError) -> &Self {
        self.responses.lock().unwrap().push((needle.to_owned(), Err(error)));

        self
    }

    /// Answer the metrics probe with this output.
    pub fn respond_to_probe(&self, output: &str) -> &Self {
        self.respond_to("read_counters", CommandResult::new(output, 0))
    }

    pub fn forget_responses(&self) -> &Self {
        self.responses.lock().unwrap().clear();

        self
    }

    /// The commands that were run, in order. Wrapped scripts are recorded decoded.
    pub fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }

    pub fn assert_ran(&self, command: &str) {
        let commands = self.commands();

        assert!(
            commands.iter().any(|ran| ran == command),
            "`{command}` did not run, only {commands:?}"
        );
    }

    pub fn assert_nothing_ran(&self) {
        assert_eq!(self.commands(), Vec::<String>::new());
    }
}

#[async_trait]
impl ServerConnector for FakeServerConnector {
    async fn run(
        &self,
        _server: &Server,
        command: &str,
        output: Option<UnboundedSender<String>>,
        _timeout: Option<Duration>,
    ) -> Result<CommandResult, ServerConnectionError> {
        let command = command
            .strip_prefix("echo ")
            .and_then(|rest| rest.strip_suffix(" | base64 -d | sh"))
            .and_then(|encoded| BASE64_STANDARD.decode(encoded).ok())
            .and_then(|script| String::from_utf8(script).ok())
            .unwrap_or_else(|| command.to_owned());

        self.commands.lock().unwrap().push(command.clone());

        let response = self
            .responses
            .lock()
            .unwrap()
            .iter()
            .find(|(needle, _)| command.contains(needle))
            .map_or_else(|| Ok(CommandResult::new("", 0)), |(_, response)| response.clone());

        if let (Some(output), Ok(result)) = (output, &response)
            && !result.output.is_empty()
        {
            let _ = output.send(result.output.clone());
        }

        response
    }
}

/// Stands in for the shells of the servers: the test holds the far end of each one.
///
/// `let mut shells = fake_shells(&app); … let mut shell = shells.opened().await;`
pub struct FakeShells {
    opener: Arc<FakeShellOpener>,
    opened: UnboundedReceiver<FakeShell>,
}

/// What the server sees of a shell. Dropping it cuts the connection.
pub struct FakeShell {
    pub server_id: i64,
    pub size: ShellSize,
    /// None for the shell of the account itself.
    pub command: Option<String>,
    pub input: mpsc::Receiver<ShellInput>,
    pub output: mpsc::Sender<ShellOutput>,
}

struct FakeShellOpener {
    refusal: Mutex<Option<ServerConnectionError>>,
    opened: UnboundedSender<FakeShell>,
}

pub fn fake_shells(app: &Application) -> FakeShells {
    let (sender, opened) = mpsc::unbounded_channel();
    let opener = Arc::new(FakeShellOpener {
        refusal: Mutex::default(),
        opened: sender,
    });

    app.swap_as(Arc::clone(&opener) as Arc<dyn ShellOpener>);

    FakeShells { opener, opened }
}

impl FakeShells {
    pub fn fail_with(&self, error: ServerConnectionError) {
        *self.opener.refusal.lock().unwrap() = Some(error);
    }

    /// The next shell that the panel opens.
    pub async fn opened(&mut self) -> FakeShell {
        self.opened.recv().await.unwrap()
    }

    pub fn assert_none_opened(&mut self) {
        assert!(self.opened.try_recv().is_err(), "a shell was opened");
    }
}

#[async_trait]
impl ShellOpener for FakeShellOpener {
    async fn open(
        &self,
        server: &Server,
        size: ShellSize,
        command: Option<&str>,
    ) -> Result<Shell, ServerConnectionError> {
        if let Some(error) = self.refusal.lock().unwrap().clone() {
            return Err(error);
        }

        let (typed, input) = mpsc::channel(1);
        let (output, printed) = mpsc::channel(1);
        let _ = self.opened.send(FakeShell {
            server_id: server.id,
            size,
            command: command.map(str::to_owned),
            input,
            output,
        });

        Ok(Shell {
            input: typed,
            output: printed,
        })
    }
}
