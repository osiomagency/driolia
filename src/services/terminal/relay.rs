use std::collections::VecDeque;
use std::pin::pin;
use std::time::{Duration, Instant};

use laravel::axum::body::Bytes;
use laravel::axum::extract::ws::{Message, WebSocket};
use serde::{Deserialize, Serialize};
use tokio::time::{self, MissedTickBehavior};

use super::{Access, TerminalLimits};
use crate::services::ssh::{Shell, ShellInput, ShellOutput, ShellSize};
use crate::support::format;

/// The most output, in bytes, sent to a page that has not displayed it yet. A page cannot slow down what it
/// receives, so it tells what it displayed.
const MAX_UNDISPLAYED_BYTES: usize = 128 * 1024;

/// The most input, in bytes, that waits for the server, for example a long text that was pasted.
const MAX_WAITING_BYTES: usize = 2 * 1024 * 1024;

const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// What the page sends besides what is typed, which comes in binary messages.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum PageMessage {
    Resized { columns: u16, rows: u16 },
    Displayed { bytes: usize },
}

/// What the panel tells the page besides the output, which goes in binary messages.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(super) enum PanelMessage<'a> {
    Opened,
    Warned { message: &'a str },
    Closed { message: &'a str },
}

/// Why a terminal was closed.
#[derive(Debug, PartialEq)]
pub(super) enum Ending {
    ShellExited,
    ServerLost,
    PageClosed,
    PageLost,
    PageMisbehaved,
    TooMuchInput,
    Unused(Duration),
    AccessLost(String),
    PanelStopped,
}

impl Ending {
    /// For the person who had it open, and for the history.
    pub(super) fn message(&self) -> String {
        match self {
            Self::ShellExited => "Session terminée.".to_owned(),
            Self::ServerLost => "Le serveur a coupé la connexion.".to_owned(),
            Self::PageClosed => "La page a été fermée.".to_owned(),
            Self::PageLost => "La page ne répondait plus.".to_owned(),
            Self::PageMisbehaved => "La page a envoyé un message que le panel ne comprend pas. Recharge-la.".to_owned(),
            Self::TooMuchInput => "Trop de texte envoyé d'un coup. Pour un gros fichier, utilise scp.".to_owned(),
            Self::Unused(limit) => format!(
                "Fermée après {} sans rien taper.",
                format::duration(limit.as_secs().try_into().unwrap_or(i64::MAX))
            ),
            Self::AccessLost(reason) => reason.clone(),
            Self::PanelStopped => "Le panel a été arrêté ou redémarré.".to_owned(),
        }
    }
}

/// Carry what is typed to the shell and what it prints to the page, until one of them stops.
pub(super) async fn relay(
    socket: &mut WebSocket,
    shell: Shell,
    access: &Access,
    limits: &TerminalLimits,
) -> laravel::Result<Ending> {
    let Shell { input, mut output } = shell;
    let mut waiting = Waiting::default();
    let mut undisplayed = 0_usize;
    let mut typed_at = Instant::now();
    let mut heard_at = Instant::now();
    let mut was_used = false;
    let mut was_warned = false;
    let mut last_check_failed = false;
    let mut checks = time::interval(limits.check_interval);
    let mut stopped = pin!(panel_stopped());

    checks.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            message = socket.recv() => {
                heard_at = Instant::now();

                match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        typed_at = heard_at;
                        was_used = true;
                        was_warned = false;
                        waiting.push(ShellInput::Typed(bytes));

                        if waiting.bytes > MAX_WAITING_BYTES {
                            return Ok(Ending::TooMuchInput);
                        }
                    }
                    Some(Ok(Message::Text(text))) => match serde_json::from_str(&text) {
                        Ok(PageMessage::Resized { columns, rows }) => {
                            waiting.push(ShellInput::Resized(ShellSize::new(columns, rows)));
                        }
                        Ok(PageMessage::Displayed { bytes }) => undisplayed = undisplayed.saturating_sub(bytes),
                        Err(_) => return Ok(Ending::PageMisbehaved),
                    },
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return Ok(Ending::PageClosed),
                }
            }

            place = input.reserve(), if !waiting.inputs.is_empty() => match place {
                Ok(place) => {
                    if let Some(input) = waiting.pop() {
                        place.send(input);
                    }
                }
                // The shell is over: its last words are still in the output.
                Err(_) => waiting = Waiting::default(),
            },

            printed = output.recv(), if undisplayed < MAX_UNDISPLAYED_BYTES => match printed {
                Some(ShellOutput::Printed(bytes)) => {
                    undisplayed += bytes.len();

                    if !send(socket, Message::Binary(bytes)).await {
                        return Ok(Ending::PageLost);
                    }
                }
                Some(ShellOutput::Exited) => return Ok(Ending::ShellExited),
                None => return Ok(Ending::ServerLost),
            },

            _ = checks.tick() => {
                let unused_for = typed_at.elapsed();

                if heard_at.elapsed() > limits.silence || !send(socket, Message::Ping(Bytes::new())).await {
                    return Ok(Ending::PageLost);
                }

                if unused_for >= limits.unused {
                    return Ok(Ending::Unused(limits.unused));
                }

                if unused_for + limits.warning >= limits.unused && !was_warned {
                    was_warned = true;
                    tell(socket, PanelMessage::Warned {
                        message: "Session bientôt fermée : appuie sur une touche pour la garder.",
                    })
                    .await;
                }

                match access.refusal(std::mem::take(&mut was_used)).await {
                    Ok(None) => last_check_failed = false,
                    Ok(Some(reason)) => return Ok(Ending::AccessLost(reason)),
                    // Once may be a busy database. Twice, the right to be here is unknown.
                    Err(error) if last_check_failed => return Err(error),
                    Err(error) => {
                        laravel::report(error);
                        last_check_failed = true;
                    }
                }
            }

            () = &mut stopped => return Ok(Ending::PanelStopped),
        }
    }
}

/// What was typed and that the server has not taken yet.
#[derive(Default)]
struct Waiting {
    inputs: VecDeque<ShellInput>,
    bytes: usize,
}

impl Waiting {
    fn push(&mut self, input: ShellInput) {
        // Only the last size counts, and a page being resized sends many.
        if let (ShellInput::Resized(_), Some(last @ ShellInput::Resized(_))) = (&input, self.inputs.back_mut()) {
            *last = input;

            return;
        }

        self.bytes += Self::weight(&input);
        self.inputs.push_back(input);
    }

    fn pop(&mut self) -> Option<ShellInput> {
        let input = self.inputs.pop_front()?;
        self.bytes -= Self::weight(&input);

        Some(input)
    }

    /// Never zero: empty messages take memory too.
    fn weight(input: &ShellInput) -> usize {
        size_of::<ShellInput>()
            + match input {
                ShellInput::Typed(bytes) => bytes.len(),
                ShellInput::Resized(_) => 0,
            }
    }
}

pub(super) async fn tell(socket: &mut WebSocket, message: PanelMessage<'_>) -> bool {
    match serde_json::to_string(&message) {
        Ok(json) => send(socket, Message::Text(json.into())).await,
        Err(_) => false,
    }
}

/// Whether the page took it in time.
async fn send(socket: &mut WebSocket, message: Message) -> bool {
    matches!(time::timeout(SEND_TIMEOUT, socket.send(message)).await, Ok(Ok(())))
}

/// Resolves when the page leaves. Whatever else it sends is dropped.
pub(super) async fn page_left(socket: &mut WebSocket) {
    while let Some(Ok(message)) = socket.recv().await {
        if matches!(message, Message::Close(_)) {
            return;
        }
    }
}

#[cfg(unix)]
async fn panel_stopped() {
    use tokio::signal::unix::{SignalKind, signal};

    let Ok(mut terminated) = signal(SignalKind::terminate()) else {
        return std::future::pending().await;
    };

    tokio::select! {
        _ = terminated.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

#[cfg(not(unix))]
async fn panel_stopped() {
    let _ = tokio::signal::ctrl_c().await;
}
