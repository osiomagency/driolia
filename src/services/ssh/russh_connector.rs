use std::borrow::Cow;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use laravel::model::update;
use russh::client::{self, Handle, Handler};
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect, Preferred, Sig};
use tokio::sync::mpsc::UnboundedSender;
use tokio::time;

use crate::config::panel::Panel;
use crate::models::Server;
use crate::services::ssh::{CommandResult, ServerConnectionError, ServerConnector};

/// The most output, in bytes, kept in memory for one command.
const MAX_KEPT_BYTES: usize = 2_000_000;

/// How often a silent server is asked whether it is still there.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

pub struct RusshConnector;

#[async_trait]
impl ServerConnector for RusshConnector {
    async fn run(
        &self,
        server: &Server,
        command: &str,
        output: Option<UnboundedSender<String>>,
        timeout: Option<Duration>,
    ) -> Result<CommandResult, ServerConnectionError> {
        let config = laravel::config().section::<Panel>().clone();
        let mut connection = connect(server, config.ssh_connect_timeout.into(), client::Config::default()).await?;
        let mut transcript = Transcript::new(output);
        let started_at = Instant::now();

        let ended = time::timeout(
            timeout.unwrap_or(config.ssh_command_timeout.into()),
            execute(&mut connection, command, &mut transcript),
        )
        .await;
        let duration_ms = i64::try_from(started_at.elapsed().as_millis()).unwrap_or(i64::MAX);

        let _ = connection.disconnect(Disconnect::ByApplication, "", "").await;

        let (exit_code, timed_out) = match ended {
            Ok(Ok(exit_code)) => (exit_code, false),
            Ok(Err(error)) => {
                return Err(ServerConnectionError::Failed(format!(
                    "La connexion à {} a été interrompue : {}",
                    server.name,
                    reason(&error)
                )));
            }
            Err(_) => (None, true),
        };

        Ok(CommandResult {
            output: transcript.finish(),
            exit_code,
            timed_out,
            duration_ms,
        })
    }
}

/// Open an authenticated connection, after making sure the server is the one met the first time.
pub(super) async fn connect(
    server: &Server,
    timeout: Duration,
    mut config: client::Config,
) -> Result<Handle<HostKeyCheck>, ServerConnectionError> {
    let Some(host) = server.host.as_deref().filter(|host| !host.trim().is_empty()) else {
        return Err(ServerConnectionError::Failed(format!(
            "Aucune adresse n'est renseignée pour {}.",
            server.name
        )));
    };
    let target = format!("{host}:{}", server.port);
    let unreachable =
        |reason: Cow<'_, str>| ServerConnectionError::Failed(format!("Impossible de joindre {target} : {reason}"));
    let port = u16::try_from(server.port).map_err(|_| unreachable("port invalide".into()))?;

    let recorded = recorded_host_key(server).await?;
    let presented = Arc::new(OnceLock::new());
    config.preferred.key = host_key_algorithms(recorded.as_deref()).into();
    config.keepalive_interval = Some(KEEPALIVE_INTERVAL);
    config.nodelay = true;
    let check = HostKeyCheck {
        recorded: recorded.clone(),
        presented: Arc::clone(&presented),
    };

    let mut connection = match time::timeout(timeout, client::connect(Arc::new(config), (host, port), check)).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(HandshakeError::HostKeyChanged)) => return Err(host_key_mismatch(&target)),
        Ok(Err(HandshakeError::Ssh(russh::Error::WrongServerSig))) => {
            return Err(ServerConnectionError::Failed(format!(
                "{target} n'a pas pu prouver son identité (signature SSH invalide)."
            )));
        }
        Ok(Err(HandshakeError::Ssh(error))) => return Err(unreachable(reason(&error))),
        Err(_) => return Err(unreachable("délai dépassé".into())),
    };

    authenticate(&mut connection, server, &target, timeout).await?;

    if recorded.is_none()
        && let Some(host_key) = presented.get()
    {
        record_host_key(server, host_key, &target).await?;
    }

    Ok(connection)
}

async fn authenticate(
    connection: &mut Handle<HostKeyCheck>,
    server: &Server,
    target: &str,
    timeout: Duration,
) -> Result<(), ServerConnectionError> {
    let failed = |reason: Cow<'_, str>| {
        ServerConnectionError::Failed(format!("L'authentification sur {target} a échoué : {reason}"))
    };
    let key = PrivateKey::from_openssh(server.private_key.as_bytes())
        .map_err(|_| failed("la clé du panel est illisible".into()))?;
    let key = PrivateKeyWithHashAlg::new(Arc::new(key), None);

    match time::timeout(timeout, connection.authenticate_publickey(&server.username, key)).await {
        Ok(Ok(result)) if result.success() => Ok(()),
        Ok(Ok(_)) => Err(ServerConnectionError::Failed(format!(
            "{target} refuse la clé du panel. Le script de connexion a-t-il bien été lancé pour l'utilisateur {} ?",
            server.username
        ))),
        Ok(Err(error)) => Err(failed(reason(&error))),
        Err(_) => Err(failed("délai dépassé".into())),
    }
}

/// Run the command and wait for its exit code, None when it was killed by a signal.
async fn execute(
    connection: &mut Handle<HostKeyCheck>,
    command: &str,
    transcript: &mut Transcript,
) -> Result<Option<i64>, russh::Error> {
    let mut channel = connection.channel_open_session().await?;
    let mut exit_code = None;

    channel.exec(true, command).await?;
    // Nobody can answer: a command that asks a question must fail now rather than wait for the timeout.
    channel.eof().await?;

    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => transcript.receive(Stream::Output, &data),
            ChannelMsg::ExtendedData { data, .. } => transcript.receive(Stream::Error, &data),
            ChannelMsg::ExitStatus { exit_status } => exit_code = Some(i64::from(exit_status)),
            ChannelMsg::ExitSignal { signal_name, .. } => {
                transcript.push(format!("\nCommande arrêtée par le signal {}\n", signal(&signal_name)));
            }
            ChannelMsg::Failure => return Err(russh::Error::RequestDenied),
            ChannelMsg::Close => return Ok(exit_code),
            _ => {}
        }
    }

    // The channel vanished without being closed: the connection itself ended.
    match (exit_code, connection.await) {
        (Some(exit_code), _) => Ok(Some(exit_code)),
        (None, Err(HandshakeError::Ssh(error))) => Err(error),
        (None, _) => Err(russh::Error::Disconnect),
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum HandshakeError {
    #[error("the host key changed")]
    HostKeyChanged,
    #[error(transparent)]
    Ssh(#[from] russh::Error),
}

/// Compares the identity of the server with the recorded one. This runs once russh has verified
/// that the server owns the key, and before anything is sent to authenticate.
pub(super) struct HostKeyCheck {
    recorded: Option<String>,
    presented: Arc<OnceLock<String>>,
}

impl Handler for HostKeyCheck {
    type Error = HandshakeError;

    async fn check_server_key(&mut self, server_key: &PublicKeyOrCertificate) -> Result<bool, HandshakeError> {
        let presented = PublicKey::from(server_key.public_key().key_data().clone())
            .to_openssh()
            .map_err(russh::Error::from)?;

        if self
            .recorded
            .as_deref()
            .is_some_and(|recorded| !is_same_host_key(recorded, &presented))
        {
            return Err(HandshakeError::HostKeyChanged);
        }

        let _ = self.presented.set(presented);

        Ok(true)
    }
}

/// The identity to expect. The database is asked again when the server in memory has none, because
/// another connection may have recorded it since it was loaded.
async fn recorded_host_key(server: &Server) -> Result<Option<String>, ServerConnectionError> {
    if server.host_key.is_some() {
        return Ok(server.host_key.clone());
    }

    Server::query()
        .filter(Server::id.eq(server.id))
        .value(Server::host_key)
        .await
        .map(Option::flatten)
        .map_err(host_key_unavailable)
}

/// Keep the identity of a server met for the first time, unless its address was changed meanwhile.
async fn record_host_key(server: &Server, host_key: &str, target: &str) -> Result<(), ServerConnectionError> {
    let recorded = update!(Server::query()
        .filter(Server::id.eq(server.id))
        .filter(Server::host.eq(server.host.clone()))
        .filter(Server::port.eq(server.port))
        .filter(Server::host_key.is_null())
    {
        host_key: host_key
    })
    .await
    .map_err(host_key_unavailable)?;

    if recorded == 0
        && let Some(other) = recorded_host_key(server).await?
        && !is_same_host_key(&other, host_key)
    {
        return Err(host_key_mismatch(target));
    }

    Ok(())
}

fn host_key_unavailable(error: laravel::Error) -> ServerConnectionError {
    laravel::report(error);

    ServerConnectionError::Failed("Le panel n'a pas pu lire ou enregistrer l'empreinte SSH du serveur.".to_owned())
}

fn host_key_mismatch(target: &str) -> ServerConnectionError {
    ServerConnectionError::HostKeyMismatch(format!(
        "L'empreinte SSH de {target} a changé depuis la première connexion. \
         Si le serveur a été réinstallé, oublie l'ancienne empreinte puis réessaie."
    ))
}

/// Only the key itself counts: the same RSA key can be announced under several algorithm names.
fn is_same_host_key(recorded: &str, presented: &str) -> bool {
    key_data(recorded).is_some_and(|recorded| Some(recorded) == key_data(presented))
}

fn key_data(host_key: &str) -> Option<&str> {
    host_key.split_whitespace().nth(1)
}

/// The algorithm of the recorded key comes first, otherwise a server with several keys could
/// present another one and look like an impostor.
fn host_key_algorithms(recorded: Option<&str>) -> Vec<Algorithm> {
    let mut algorithms = Preferred::DEFAULT.key.to_vec();
    let recorded = recorded
        .and_then(key_data)
        .and_then(|data| BASE64_STANDARD.decode(data).ok())
        .and_then(|data| PublicKey::from_bytes(&data).ok())
        .map(|key| key.algorithm());

    if let Some(recorded) = recorded {
        algorithms.sort_by_key(|algorithm| match (algorithm, &recorded) {
            (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => false,
            _ => *algorithm != recorded,
        });
    }

    algorithms
}

/// Why a connection failed, in French for the usual causes.
pub(super) fn reason(error: &russh::Error) -> Cow<'static, str> {
    match error {
        russh::Error::IO(error) => match error.kind() {
            io::ErrorKind::ConnectionRefused => "connexion refusée".into(),
            io::ErrorKind::TimedOut => "délai dépassé".into(),
            io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => "réseau inaccessible".into(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::UnexpectedEof => {
                "le serveur a fermé la connexion".into()
            }
            _ => error.to_string().into(),
        },
        russh::Error::HUP | russh::Error::Disconnect | russh::Error::SendError | russh::Error::RecvError => {
            "le serveur a fermé la connexion".into()
        }
        russh::Error::KeepaliveTimeout => "le serveur ne répond plus".into(),
        russh::Error::RequestDenied | russh::Error::ChannelOpenFailure(_) => {
            "le serveur refuse d'exécuter des commandes".into()
        }
        _ => error.to_string().into(),
    }
}

fn signal(signal: &Sig) -> String {
    match signal {
        Sig::Custom(name) => name.clone(),
        _ => format!("SIG{signal:?}"),
    }
}

#[derive(Clone, Copy)]
pub(in crate::services) enum Stream {
    Output,
    Error,
}

/// What a command printed: everything is passed on as it arrives, the beginning is kept.
pub(in crate::services) struct Transcript {
    kept: String,
    listener: Option<UnboundedSender<String>>,
    output: Utf8Decoder,
    error: Utf8Decoder,
}

impl Transcript {
    pub(in crate::services) fn new(listener: Option<UnboundedSender<String>>) -> Self {
        Self {
            kept: String::new(),
            listener,
            output: Utf8Decoder::default(),
            error: Utf8Decoder::default(),
        }
    }

    pub(in crate::services) fn receive(&mut self, stream: Stream, bytes: &[u8]) {
        let decoder = match stream {
            Stream::Output => &mut self.output,
            Stream::Error => &mut self.error,
        };
        let text = decoder.decode(bytes);

        self.push(text);
    }

    fn push(&mut self, mut text: String) {
        // A binary file shown by mistake: PostgreSQL refuses a text that holds this character.
        text.retain(|character| character != '\0');

        if text.is_empty() {
            return;
        }

        let room = MAX_KEPT_BYTES.saturating_sub(self.kept.len());
        self.kept.push_str(&text[..text.floor_char_boundary(room)]);

        // Nobody may be listening any more: the command goes on and its output is still kept.
        if let Some(listener) = &self.listener {
            let _ = listener.send(text);
        }
    }

    pub(in crate::services) fn finish(mut self) -> String {
        for rest in [self.output.finish(), self.error.finish()] {
            self.push(rest);
        }

        self.kept
    }
}

/// Decodes text that arrives in packets, which may cut a character in two.
#[derive(Default)]
struct Utf8Decoder {
    pending: Vec<u8>,
}

impl Utf8Decoder {
    fn decode(&mut self, bytes: &[u8]) -> String {
        self.pending.extend_from_slice(bytes);

        let unfinished = self
            .pending
            .utf8_chunks()
            .last()
            .map(|chunk| chunk.invalid())
            .filter(|invalid| std::str::from_utf8(invalid).is_err_and(|error| error.error_len().is_none()))
            .map_or(0, <[u8]>::len);
        let rest = self.pending.split_off(self.pending.len() - unfinished);
        let complete = std::mem::replace(&mut self.pending, rest);

        String::from_utf8(complete).unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
    }

    fn finish(&mut self) -> String {
        String::from_utf8_lossy(&std::mem::take(&mut self.pending)).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use russh::keys::key::safe_rng;
    use tokio::sync::mpsc;

    use super::*;

    #[test]
    fn characters_cut_between_packets_are_put_back_together() {
        let text = "é € 😀";
        let mut decoder = Utf8Decoder::default();

        let decoded: String = text.as_bytes().chunks(1).map(|byte| decoder.decode(byte)).collect();

        assert_eq!(decoded, text);
        assert_eq!(decoder.finish(), "");
    }

    #[test]
    fn bytes_that_are_not_text_are_replaced_without_waiting() {
        let mut decoder = Utf8Decoder::default();

        assert_eq!(decoder.decode(b"a\xffb"), "a\u{fffd}b");
        assert_eq!(decoder.decode(b"\xe2\x82"), "");
        assert_eq!(decoder.finish(), "\u{fffd}");
    }

    #[test]
    fn each_stream_keeps_its_own_unfinished_character() {
        let mut transcript = Transcript::new(None);

        transcript.receive(Stream::Output, b"caf\xc3");
        transcript.receive(Stream::Error, b"!");
        transcript.receive(Stream::Output, b"\xa9");

        assert_eq!(transcript.finish(), "caf!é");
    }

    #[test]
    fn huge_outputs_are_passed_on_entirely_but_only_their_beginning_is_kept() {
        let (listener, mut received) = mpsc::unbounded_channel();
        let mut transcript = Transcript::new(Some(listener));
        let packet = vec![b'x'; 32_768];

        for _ in 0..100 {
            transcript.receive(Stream::Output, &packet);
        }

        let kept = transcript.finish().len();
        let mut passed_on = 0;

        while let Some(text) = received.blocking_recv() {
            passed_on += text.len();
        }

        assert_eq!(passed_on, 3_276_800);
        assert_eq!(kept, MAX_KEPT_BYTES);
    }

    #[test]
    fn the_algorithm_of_the_recorded_key_is_asked_for_first() {
        let algorithm = Algorithm::Ecdsa {
            curve: russh::keys::EcdsaCurve::NistP256,
        };
        let key = PrivateKey::random(&mut safe_rng(), algorithm.clone()).unwrap();
        let recorded = key.public_key().to_openssh().unwrap();

        assert_eq!(host_key_algorithms(Some(&recorded))[0], algorithm);
        assert_eq!(host_key_algorithms(None), Preferred::DEFAULT.key.to_vec());
        assert_eq!(host_key_algorithms(Some("unreadable")), Preferred::DEFAULT.key.to_vec());
    }

    #[test]
    fn null_characters_are_left_out() {
        let mut transcript = Transcript::new(None);
        transcript.receive(Stream::Output, b"\x7fELF\0\0ok");

        assert_eq!(transcript.finish(), "\u{7f}ELFok");
    }

    #[test]
    fn host_keys_are_compared_by_their_data() {
        assert!(is_same_host_key("rsa-sha2-512 AAAA", "ssh-rsa AAAA comment"));
        assert!(!is_same_host_key("ssh-rsa AAAA", "ssh-rsa AAAB"));
        assert!(!is_same_host_key("", ""));
    }
}
