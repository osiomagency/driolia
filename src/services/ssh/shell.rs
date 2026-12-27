//! Interactive shells, for the terminal of the panel.

use std::time::Duration;

use async_trait::async_trait;
use laravel::axum::body::Bytes;
use laravel::container::singleton;
use russh::client::{self, Handle, Msg};
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Disconnect};
use tokio::sync::mpsc;
use tokio::time;

use crate::config::panel::Panel;
use crate::models::Server;
use crate::services::ssh::russh_connector::{HostKeyCheck, connect, reason};
use crate::services::ssh::{RusshConnector, ServerConnectionError};

/// The most output, in bytes, the server may send before it is read. It then waits, so that a program
/// that prints without end neither fills the memory of the panel nor delays an answer to Ctrl+C.
const OUTPUT_WINDOW: u32 = 128 * 1024;

const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Opens shells on the servers connected over SSH. Tests swap in `testing::fake_shells`.
#[async_trait]
pub trait ShellOpener: Send + Sync {
    /// `command` runs in place of the shell of the account the panel connects with.
    async fn open(
        &self,
        server: &Server,
        size: ShellSize,
        command: Option<&str>,
    ) -> Result<Shell, ServerConnectionError>;
}

#[singleton(as = dyn ShellOpener)]
async fn shell_opener() -> laravel::Result<RusshConnector> {
    Ok(RusshConnector)
}

/// Both ends of a shell. Dropping them closes it on the server.
pub struct Shell {
    pub input: mpsc::Sender<ShellInput>,
    /// Ends without `ShellOutput::Exited` when the connection was lost.
    pub output: mpsc::Receiver<ShellOutput>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellInput {
    Typed(Bytes),
    Resized(ShellSize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellOutput {
    Printed(Bytes),
    Exited,
}

/// In characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShellSize {
    columns: u16,
    rows: u16,
}

impl ShellSize {
    /// Kept within what a screen can show: programs allocate memory for it on the server.
    pub fn new(columns: u16, rows: u16) -> Self {
        Self {
            columns: columns.clamp(2, 500),
            rows: rows.clamp(1, 300),
        }
    }

    pub fn columns(self) -> u16 {
        self.columns
    }

    pub fn rows(self) -> u16 {
        self.rows
    }
}

#[async_trait]
impl ShellOpener for RusshConnector {
    async fn open(
        &self,
        server: &Server,
        size: ShellSize,
        command: Option<&str>,
    ) -> Result<Shell, ServerConnectionError> {
        let timeout: Duration = laravel::config().section::<Panel>().ssh_connect_timeout.into();
        let mut config = client::Config::default();
        config.window_size = OUTPUT_WINDOW;
        let connection = connect(server, timeout, config).await?;
        let refused = |reason: &str| {
            ServerConnectionError::Failed(format!("{} n'a pas ouvert de terminal : {reason}", server.name))
        };
        let channel = time::timeout(timeout, start(&connection, size, command))
            .await
            .map_err(|_| refused("délai dépassé"))?
            .map_err(|error| refused(&reason(&error)))?;

        let (input, typed) = mpsc::channel(1);
        let (printed, output) = mpsc::channel(1);

        tokio::spawn(run(connection, channel, typed, printed));

        Ok(Shell { input, output })
    }
}

async fn start(
    connection: &Handle<HostKeyCheck>,
    size: ShellSize,
    command: Option<&str>,
) -> Result<Channel<Msg>, russh::Error> {
    let mut channel = connection.channel_open_session().await?;
    let (columns, rows) = (size.columns.into(), size.rows.into());

    channel
        .request_pty(true, "xterm-256color", columns, rows, 0, 0, &[])
        .await?;
    accepted(&mut channel).await?;

    // Only the character set, so that accents work and the messages stay in the language of the server.
    // A server may ignore both.
    channel.set_env(false, "LC_CTYPE", "C.UTF-8").await?;
    channel.set_env(false, "COLORTERM", "truecolor").await?;

    match command {
        Some(command) => channel.exec(true, command).await?,
        None => channel.request_shell(true).await?,
    }
    accepted(&mut channel).await?;

    Ok(channel)
}

async fn accepted(channel: &mut Channel<Msg>) -> Result<(), russh::Error> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::Failure) => return Err(russh::Error::RequestDenied),
            Some(ChannelMsg::Close) | None => return Err(russh::Error::Disconnect),
            Some(_) => {}
        }
    }
}

/// Carry both directions until one of them ends, then close everything.
async fn run(
    connection: Handle<HostKeyCheck>,
    channel: Channel<Msg>,
    typed: mpsc::Receiver<ShellInput>,
    printed: mpsc::Sender<ShellOutput>,
) {
    let (mut reader, writer) = channel.split();

    tokio::select! {
        () = write(&writer, typed) => {}
        () = read(&mut reader, &printed) => {}
        // The server may accept no more input and print nothing: neither of the others would notice.
        () = printed.closed() => {}
    }

    let _ = time::timeout(CLOSE_TIMEOUT, async {
        let _ = writer.close().await;
        let _ = connection.disconnect(Disconnect::ByApplication, "", "").await;
    })
    .await;
}

async fn write(writer: &ChannelWriteHalf<Msg>, mut typed: mpsc::Receiver<ShellInput>) {
    while let Some(input) = typed.recv().await {
        let sent = match input {
            ShellInput::Typed(bytes) => writer.data_bytes(bytes).await,
            ShellInput::Resized(size) => writer.window_change(size.columns.into(), size.rows.into(), 0, 0).await,
        };

        if sent.is_err() {
            // What the server printed last is still to be read.
            std::future::pending::<()>().await;
        }
    }
}

async fn read(reader: &mut ChannelReadHalf, printed: &mpsc::Sender<ShellOutput>) {
    while let Some(message) = reader.wait().await {
        let output = match message {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => ShellOutput::Printed(data),
            ChannelMsg::Close => ShellOutput::Exited,
            _ => continue,
        };
        let is_over = output == ShellOutput::Exited;

        if printed.send(output).await.is_err() || is_over {
            return;
        }
    }
}
