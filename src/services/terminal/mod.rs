//! Interactive sessions on the servers: a shell on one side, a page of the panel on the other.
//! Nothing that is typed or printed is kept, only when a session was opened, by whom, and how it ended.

mod access;
mod live_terminals;
mod relay;

use std::time::{Duration, Instant};

use laravel::axum::extract::ws::{Message, WebSocket};
use laravel::container::singleton;
use laravel::model::{create, update};
use tokio::time;

use crate::models::{CommandLog, Server, User};
use crate::services::ssh::{Shell, ShellOpener, ShellSize};
use crate::support::format;

pub use access::Access;
pub use live_terminals::LiveTerminals;
use relay::{Ending, PanelMessage, page_left, relay, tell};

const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// The largest message a page may send, in bytes. It cuts what is pasted into smaller ones.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

pub struct TerminalLimits {
    pub per_account: usize,
    /// A terminal in which nothing is typed for this long is closed.
    pub unused: Duration,
    /// How long before that the page says so.
    pub warning: Duration,
    /// How often the page is asked whether it is still there, and the account whether it may still be.
    pub check_interval: Duration,
    /// How long a page may leave these questions without an answer.
    pub silence: Duration,
}

impl Default for TerminalLimits {
    fn default() -> Self {
        Self {
            per_account: 8,
            unused: Duration::from_hours(1),
            warning: Duration::from_mins(2),
            check_interval: Duration::from_secs(20),
            silence: Duration::from_mins(1),
        }
    }
}

#[singleton]
async fn terminal_limits() -> laravel::Result<TerminalLimits> {
    Ok(TerminalLimits::default())
}

/// Open a shell on the server for this page, and stay until one of them leaves.
pub async fn serve(
    mut socket: WebSocket,
    server: Server,
    user: User,
    access: Access,
    size: ShellSize,
) -> laravel::Result<()> {
    let limits = laravel::resolve::<TerminalLimits>().await?;
    let terminals = laravel::resolve::<LiveTerminals>().await?;
    let Some(_place) = terminals.take_place(user.id, limits.per_account) else {
        let message = format!(
            "Tu as déjà {} sessions ouvertes. Ferme une des autres pages, puis réessaie.",
            limits.per_account
        );
        close(&mut socket, &message).await;

        return Ok(());
    };

    let log = create!(CommandLog {
        server_id: server.id,
        user_id: user.id,
        command: CommandLog::TERMINAL_SESSION
    })
    .await?;
    let opener = laravel::resolve::<dyn ShellOpener>().await?;
    let command = access.limits().session(&server);
    let opened = tokio::select! {
        opened = opener.open(&server, size, command.as_deref()) => opened.map_err(|error| error.to_string()),
        () = page_left(&mut socket) => Err("La page a été fermée avant l'ouverture de la session.".to_owned()),
    };

    let shell = match opened {
        Ok(shell) => shell,
        Err(reason) => {
            let recorded = record(&log, None, &reason).await;
            close(&mut socket, &reason).await;

            return recorded;
        }
    };

    let opened_at = Instant::now();
    let ending = run(&mut socket, shell, &access, &limits).await;
    let duration = opened_at.elapsed();
    let reason = match &ending {
        Ok(ending) => ending.message(),
        Err(_) => "Le panel n'a pas pu vérifier tes droits. Réessaie.".to_owned(),
    };

    let recorded = record(&log, Some(duration), &reason).await;
    close(&mut socket, &reason).await;

    ending.and(recorded)
}

async fn run(
    socket: &mut WebSocket,
    shell: Shell,
    access: &Access,
    limits: &TerminalLimits,
) -> laravel::Result<Ending> {
    if !tell(socket, PanelMessage::Opened).await {
        return Ok(Ending::PageLost);
    }

    relay(socket, shell, access, limits).await
}

/// Say why, then wait for the page to have read it: what it was still sending would otherwise reset the
/// connection, and the end of the output would be lost with the reason.
async fn close(socket: &mut WebSocket, message: &str) {
    let _ = time::timeout(CLOSE_TIMEOUT, async {
        if tell(socket, PanelMessage::Closed { message }).await && socket.send(Message::Close(None)).await.is_ok() {
            page_left(socket).await;
        }
    })
    .await;
}

/// `duration` is None when the session could not be opened. The server may have been removed meanwhile.
async fn record(log: &CommandLog, duration: Option<Duration>, reason: &str) -> laravel::Result<()> {
    let seconds = duration.map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX));
    let output = match seconds {
        Some(seconds) if seconds < 60 => format!("Session de {seconds} s. {reason}"),
        Some(seconds) => format!("Session de {}. {reason}", format::duration(seconds)),
        None => reason.to_owned(),
    };

    update!(CommandLog::query().filter(CommandLog::id.eq(log.id)) {
        exit_code: duration.map(|_| 0),
        duration_ms: duration.map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)),
        output: output
    })
    .await?;

    Ok(())
}
