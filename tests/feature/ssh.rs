//! The SSH layer, against a server that speaks the real protocol and answers scripted commands.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use laravel::model::{create, update};
use laravel::testing::prelude::*;
use russh::keys::key::safe_rng;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Disconnect, Pty, Sig};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use app::models::{Server, ServerStatus};
use app::services::ssh::{
    CommandResult, ServerConnectionError, ServerConnector, Shell, ShellInput, ShellOpener, ShellOutput, ShellSize,
    generate_key_pair,
};

/// An SSH server listening on this machine. It stops with the test.
struct TestSshServer {
    port: i64,
    host_key: String,
    authentications: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
}

impl TestSshServer {
    /// Start a server that only lets this public key in.
    async fn start(authorized_key: &str) -> Self {
        let host_key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Self {
            port: i64::from(listener.local_addr().unwrap().port()),
            host_key: host_key.public_key().to_openssh().unwrap(),
            authentications: Arc::default(),
            connections: Arc::default(),
        };
        let client = TestClient {
            authorized_key: PublicKey::from_openssh(authorized_key).unwrap(),
            authentications: Arc::clone(&server.authentications),
            terminal: String::new(),
        };

        let mut config = server::Config::default();
        config.keys = vec![host_key];
        config.auth_rejection_time = Duration::ZERO;
        let config = Arc::new(config);
        let connections = Arc::clone(&server.connections);

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                // Linux would hold a small packet back until the one before it is acknowledged.
                stream.set_nodelay(true).unwrap();
                let (config, client) = (Arc::clone(&config), client.clone());
                let connections = Arc::clone(&connections);

                tokio::spawn(async move {
                    connections.fetch_add(1, Ordering::SeqCst);

                    if let Ok(session) = server::run_stream(config, stream, client).await {
                        let _ = session.await;
                    }

                    connections.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        server
    }

    fn authentications(&self) -> usize {
        self.authentications.load(Ordering::SeqCst)
    }

    async fn assert_no_connection_left(&self) {
        for _ in 0..200 {
            if self.connections.load(Ordering::SeqCst) == 0 {
                return;
            }

            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        panic!("a connection is still open");
    }
}

#[derive(Clone)]
struct TestClient {
    authorized_key: PublicKey,
    authentications: Arc<AtomicUsize>,
    terminal: String,
}

impl server::Handler for TestClient {
    type Error = russh::Error;

    async fn auth_publickey(&mut self, _user: &str, key: VerifiedPublicKey<'_>) -> Result<Auth, russh::Error> {
        self.authentications.fetch_add(1, Ordering::SeqCst);

        if key.public_key.key_data() == self.authorized_key.key_data() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), russh::Error> {
        reply.accept().await;

        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        columns: u32,
        rows: u32,
        _width: u32,
        _height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        if rows == 13 {
            return session.channel_failure(channel);
        }

        self.terminal = format!("{term} {columns}x{rows}\n");

        session.channel_success(channel)
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), russh::Error> {
        session.channel_success(channel)?;
        session.data(channel, self.terminal.clone())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        columns: u32,
        rows: u32,
        _width: u32,
        _height: u32,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        session.data(channel, format!("{columns}x{rows}\n"))
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), russh::Error> {
        match data {
            b"exit" => {
                session.data(channel, "au revoir\n")?;
                session.exit_status_request(channel, 0)?;
                session.close(channel)
            }
            b"machine stops" => session.disconnect(Disconnect::ByApplication, "", ""),
            typed => session.data(channel, typed.to_vec()),
        }
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let command = String::from_utf8_lossy(command).into_owned();
        let handle = session.handle();

        session.channel_success(channel)?;

        tokio::spawn(async move {
            let pause = || tokio::time::sleep(Duration::from_millis(30));
            let mut exit_code = 0;

            match command.as_str() {
                "both streams" => {
                    let _ = handle.data(channel, "sortie\n").await;
                    pause().await;
                    let _ = handle.extended_data(channel, 1, "erreur\n").await;
                    exit_code = 3;
                }
                "cut character" => {
                    let _ = handle.data(channel, &b"caf\xc3"[..]).await;
                    pause().await;
                    let _ = handle.data(channel, &b"\xa9\n"[..]).await;
                }
                "never ends" => {
                    let _ = handle.data(channel, "début\n").await;
                    return;
                }
                "killed" => {
                    let _ = handle
                        .exit_signal_request(channel, Sig::KILL, false, String::new(), String::new())
                        .await;
                    let _ = handle.close(channel).await;
                    return;
                }
                "machine stops" => {
                    let _ = handle
                        .disconnect(Disconnect::ByApplication, String::new(), String::new())
                        .await;
                    return;
                }
                _ => {}
            }

            let _ = handle.exit_status_request(channel, exit_code).await;
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
        });

        Ok(())
    }
}

/// A server of the panel that points to this machine and was never connected.
async fn server_on_port(port: i64) -> laravel::Result<Server> {
    let key_pair = generate_key_pair()?;

    create!(Server::factory().pending() {
        name: "web-1",
        host: "127.0.0.1",
        port,
        private_key: key_pair.private_key,
        public_key: key_pair.public_key,
    })
    .await
}

async fn connect_to_a_test_server() -> laravel::Result<(TestSshServer, Server)> {
    let mut server = server_on_port(1).await?;
    let ssh = TestSshServer::start(&server.public_key).await;

    update!(server { port: ssh.port }).await?;

    Ok((ssh, server))
}

async fn run(server: &Server, command: &str) -> Result<CommandResult, ServerConnectionError> {
    let connector = laravel::resolve::<dyn ServerConnector>().await.unwrap();

    connector.run(server, command, None, Some(Duration::from_secs(5))).await
}

#[laravel::test]
fn generated_keys_are_in_the_openssh_format(_app: Application) -> laravel::Result<()> {
    let key_pair = generate_key_pair()?;
    let private_key = PrivateKey::from_openssh(&key_pair.private_key).unwrap();

    assert!(
        key_pair
            .private_key
            .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n")
    );
    assert!(key_pair.public_key.starts_with("ssh-ed25519 "));
    assert!(key_pair.public_key.ends_with(" driolia-panel"));
    assert_eq!(private_key.public_key().to_openssh().unwrap(), key_pair.public_key);
    assert_ne!(generate_key_pair()?.public_key, key_pair.public_key);

    Ok(())
}

#[laravel::test]
async fn a_command_returns_both_streams_and_its_exit_code(_app: Application) -> laravel::Result<()> {
    let (_ssh, server) = connect_to_a_test_server().await?;

    let result = run(&server, "both streams").await.unwrap();

    assert_eq!(result.output, "sortie\nerreur\n");
    assert_eq!(result.exit_code, Some(3));
    assert!(!result.timed_out);
    assert!(result.duration_ms >= 30, "{}", result.duration_ms);

    Ok(())
}

#[laravel::test]
async fn output_is_sent_as_it_arrives_without_cutting_characters(_app: Application) -> laravel::Result<()> {
    let (_ssh, server) = connect_to_a_test_server().await?;
    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let (sender, mut received) = mpsc::unbounded_channel();

    let result = connector
        .run(&server, "cut character", Some(sender), None)
        .await
        .unwrap();

    assert_eq!(result.output, "café\n");
    assert_eq!(received.recv().await.as_deref(), Some("caf"));
    assert_eq!(received.recv().await.as_deref(), Some("é\n"));
    assert_eq!(received.recv().await, None);

    Ok(())
}

#[laravel::test]
async fn a_command_that_takes_too_long_keeps_what_it_printed(_app: Application) -> laravel::Result<()> {
    let (_ssh, server) = connect_to_a_test_server().await?;
    let connector = laravel::resolve::<dyn ServerConnector>().await?;

    let result = connector
        .run(&server, "never ends", None, Some(Duration::from_millis(400)))
        .await
        .unwrap();

    assert_eq!(result.output, "début\n");
    assert_eq!(result.exit_code, None);
    assert!(result.timed_out);
    assert!(!result.is_successful());

    Ok(())
}

#[laravel::test]
async fn a_command_killed_by_a_signal_has_no_exit_code(_app: Application) -> laravel::Result<()> {
    let (_ssh, server) = connect_to_a_test_server().await?;

    let result = run(&server, "killed").await.unwrap();

    assert_eq!(result.exit_code, None);
    assert!(!result.timed_out);
    assert_eq!(result.output, "\nCommande arrêtée par le signal SIGKILL\n");

    Ok(())
}

#[laravel::test]
async fn a_connection_lost_during_a_command_is_reported(_app: Application) -> laravel::Result<()> {
    let (_ssh, server) = connect_to_a_test_server().await?;

    let error = run(&server, "machine stops").await.unwrap_err();

    assert_eq!(
        error.to_string(),
        "La connexion à web-1 a été interrompue : le serveur a fermé la connexion"
    );

    Ok(())
}

async fn open_shell(server: &Server, size: ShellSize) -> Result<Shell, ServerConnectionError> {
    let opener = laravel::resolve::<dyn ShellOpener>().await.unwrap();

    opener.open(server, size, None).await
}

async fn type_in(shell: &Shell, text: &'static str) {
    shell.input.send(ShellInput::Typed(text.into())).await.unwrap();
}

/// Read until this text was printed.
async fn wait_for(shell: &mut Shell, text: &str) -> String {
    let mut output = Vec::new();

    loop {
        match tokio::time::timeout(Duration::from_secs(10), shell.output.recv()).await {
            Ok(Some(ShellOutput::Printed(bytes))) => output.extend_from_slice(&bytes),
            other => panic!("{other:?} came before `{text}`: {}", String::from_utf8_lossy(&output)),
        }

        let printed = String::from_utf8_lossy(&output);

        if printed.contains(text) {
            return printed.into_owned();
        }
    }
}

#[laravel::test]
async fn a_shell_carries_what_is_typed_and_its_size(_app: Application) -> laravel::Result<()> {
    let (ssh, server) = connect_to_a_test_server().await?;

    let mut shell = open_shell(&server, ShellSize::new(100, 30)).await.unwrap();
    wait_for(&mut shell, "xterm-256color 100x30\n").await;

    type_in(&shell, "café").await;
    wait_for(&mut shell, "café").await;

    shell
        .input
        .send(ShellInput::Resized(ShellSize::new(61, 21)))
        .await
        .unwrap();
    wait_for(&mut shell, "61x21\n").await;

    type_in(&shell, "exit").await;
    wait_for(&mut shell, "au revoir\n").await;
    assert_eq!(shell.output.recv().await, Some(ShellOutput::Exited));
    assert_eq!(shell.output.recv().await, None);
    ssh.assert_no_connection_left().await;
    assert_eq!(server.fresh().await?.unwrap().host_key, Some(ssh.host_key));

    Ok(())
}

#[laravel::test]
async fn a_shell_that_nobody_holds_any_more_is_closed_on_the_server(_app: Application) -> laravel::Result<()> {
    let (ssh, server) = connect_to_a_test_server().await?;

    let mut shell = open_shell(&server, ShellSize::new(80, 24)).await.unwrap();
    wait_for(&mut shell, "80x24\n").await;
    assert_eq!(ssh.connections.load(Ordering::SeqCst), 1);
    drop(shell);

    ssh.assert_no_connection_left().await;

    Ok(())
}

#[laravel::test]
async fn a_shell_whose_connection_is_lost_did_not_exit(_app: Application) -> laravel::Result<()> {
    let (_ssh, server) = connect_to_a_test_server().await?;

    let mut shell = open_shell(&server, ShellSize::new(80, 24)).await.unwrap();
    wait_for(&mut shell, "80x24\n").await;
    type_in(&shell, "machine stops").await;

    assert_eq!(shell.output.recv().await, None);

    Ok(())
}

#[laravel::test]
async fn a_shell_that_cannot_be_opened_is_explained(_app: Application) -> laravel::Result<()> {
    let (ssh, mut server) = connect_to_a_test_server().await?;

    // The test server gives no terminal of thirteen rows.
    let error = open_shell(&server, ShellSize::new(80, 13)).await.err().unwrap();
    assert!(
        error.to_string().starts_with("web-1 n'a pas ouvert de terminal : "),
        "{error}"
    );

    let other_key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
    let recorded = other_key.public_key().to_openssh().unwrap();
    update!(server { host_key: recorded }).await?;

    assert!(matches!(
        open_shell(&server, ShellSize::new(80, 24)).await.err(),
        Some(ServerConnectionError::HostKeyMismatch(_))
    ));
    assert_eq!(ssh.authentications(), 1);

    Ok(())
}

#[laravel::test]
async fn the_identity_of_the_server_is_recorded_at_the_first_connection(_app: Application) -> laravel::Result<()> {
    let (ssh, server) = connect_to_a_test_server().await?;

    run(&server, "true").await.unwrap();

    let connected = server.fresh().await?.unwrap();

    assert_eq!(connected.host_key.as_deref(), Some(ssh.host_key.as_str()));
    assert_eq!(connected.status, ServerStatus::Pending);
    assert!(run(&connected, "true").await.unwrap().is_successful());

    Ok(())
}

#[laravel::test]
async fn a_server_whose_identity_changed_is_refused_before_authentication(_app: Application) -> laravel::Result<()> {
    let (ssh, mut server) = connect_to_a_test_server().await?;
    let before = server.fresh().await?.unwrap();
    let other_key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
    let recorded = other_key.public_key().to_openssh().unwrap();

    update!(server { host_key: &recorded }).await?;

    let expected = ServerConnectionError::HostKeyMismatch(format!(
        "L'empreinte SSH de 127.0.0.1:{} a changé depuis la première connexion. \
         Si le serveur a été réinstallé, oublie l'ancienne empreinte puis réessaie.",
        ssh.port
    ));

    assert_eq!(run(&server, "true").await.unwrap_err(), expected);
    // Loaded before the identity was recorded: the panel must not trust the new one either.
    assert_eq!(run(&before, "true").await.unwrap_err(), expected);
    assert_eq!(ssh.authentications(), 0);
    assert_eq!(server.fresh().await?.unwrap().host_key, Some(recorded));

    Ok(())
}

#[laravel::test]
async fn a_server_that_refuses_the_key_is_explained_and_not_trusted(_app: Application) -> laravel::Result<()> {
    let other = generate_key_pair()?;
    let ssh = TestSshServer::start(&other.public_key).await;
    let server = server_on_port(ssh.port).await?;

    let error = run(&server, "true").await.unwrap_err();

    assert_eq!(
        error.to_string(),
        format!(
            "127.0.0.1:{} refuse la clé du panel. Le script de connexion a-t-il bien été lancé pour l'utilisateur root ?",
            ssh.port
        )
    );
    assert_eq!(server.fresh().await?.unwrap().host_key, None);

    Ok(())
}

#[laravel::test]
async fn a_server_without_an_address_or_that_is_down_is_explained(_app: Application) -> laravel::Result<()> {
    let free_port = TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port();
    let mut server = server_on_port(i64::from(free_port)).await?;

    let error = run(&server, "true").await.unwrap_err().to_string();
    assert!(
        error.starts_with(&format!("Impossible de joindre 127.0.0.1:{free_port} : ")),
        "{error}"
    );

    update!(server { host: None::<String> }).await?;

    assert_eq!(
        run(&server, "true").await.unwrap_err().to_string(),
        "Aucune adresse n'est renseignée pour web-1."
    );

    Ok(())
}

fn app_with_a_short_connect_timeout() -> Application {
    app::testing::configure()
        .with_env("PANEL_SSH_CONNECT_TIMEOUT", "1")
        .create()
}

#[laravel::test(app = app_with_a_short_connect_timeout)]
async fn a_server_that_accepts_but_never_answers_times_out() -> laravel::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = server_on_port(i64::from(port)).await?;
    let started_at = Instant::now();

    let error = run(&server, "true").await.unwrap_err();

    assert_eq!(
        error.to_string(),
        format!("Impossible de joindre 127.0.0.1:{port} : délai dépassé")
    );
    assert!(started_at.elapsed() < Duration::from_secs(4));

    Ok(())
}

/// Against another implementation of SSH, running real commands in a POSIX shell. It must listen on
/// 127.0.0.1:$SSH_TEST_PORT and accept the key of the file $SSH_TEST_KEY for any account.
#[laravel::test]
#[ignore = "needs a running SSH server, see SSH_TEST_PORT and SSH_TEST_KEY"]
async fn a_real_ssh_server_can_be_used(_app: Application) -> laravel::Result<()> {
    let port: i64 = std::env::var("SSH_TEST_PORT").unwrap().parse().unwrap();
    let private_key = std::fs::read_to_string(std::env::var("SSH_TEST_KEY").unwrap())?;
    let mut server = server_on_port(port).await?;
    update!(server { private_key }).await?;

    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let (sender, mut received) = mpsc::unbounded_channel();
    let started_at = Instant::now();
    let arrivals = tokio::spawn(async move {
        let mut arrivals = Vec::new();

        while let Some(text) = received.recv().await {
            arrivals.push((started_at.elapsed(), text));
        }

        arrivals
    });

    let result = connector
        .run(
            &server,
            "echo café; sleep 1; echo erreur >&2; exit 7",
            Some(sender),
            None,
        )
        .await
        .unwrap();
    let arrivals = arrivals.await.unwrap();

    assert_eq!(result.output, "café\nerreur\n");
    assert_eq!(result.exit_code, Some(7));
    assert_eq!(arrivals.len(), 2);
    assert!(
        arrivals[1].0 - arrivals[0].0 > Duration::from_millis(700),
        "the output was not streamed: {arrivals:?}"
    );

    let mut connected = server.fresh().await?.unwrap();
    assert!(connected.host_key.as_deref().unwrap().starts_with("ssh-ed25519 "));
    assert!(run(&connected, "true").await.unwrap().is_successful());

    let huge = connector
        .run(&connected, "head -c 6000000 /dev/zero | tr '\\0' x", None, None)
        .await
        .unwrap();
    assert_eq!(huge.exit_code, Some(0));
    assert_eq!(huge.output.len(), 2_000_000);

    let slow = connector
        .run(&connected, "echo début; sleep 5", None, Some(Duration::from_secs(1)))
        .await
        .unwrap();
    assert!(slow.timed_out);
    assert_eq!((slow.output.as_str(), slow.exit_code), ("début\n", None));

    let other_key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
    update!(connected {
        host_key: other_key.public_key().to_openssh().unwrap()
    })
    .await?;
    assert!(matches!(
        run(&connected, "true").await,
        Err(ServerConnectionError::HostKeyMismatch(_))
    ));

    Ok(())
}

/// See `a_real_ssh_server_can_be_used`.
#[laravel::test]
#[ignore = "needs a running SSH server, see SSH_TEST_PORT and SSH_TEST_KEY"]
async fn a_real_ssh_server_gives_a_terminal(_app: Application) -> laravel::Result<()> {
    let port: i64 = std::env::var("SSH_TEST_PORT").unwrap().parse().unwrap();
    let private_key = std::fs::read_to_string(std::env::var("SSH_TEST_KEY").unwrap())?;
    let mut server = server_on_port(port).await?;
    update!(server { private_key }).await?;

    let mut shell = open_shell(&server, ShellSize::new(97, 31)).await.unwrap();
    type_in(&shell, "stty size; printf 'caf\\303\\251 %s\\n' $TERM; tty\r").await;
    let printed = wait_for(&mut shell, "/dev/pts/").await;
    assert!(printed.contains("31 97"), "{printed}");
    assert!(printed.contains("café xterm-256color"), "{printed}");

    // A program that prints without end does not delay the answer to Ctrl+C.
    type_in(&shell, "yes\r").await;
    wait_for(&mut shell, "y\r\ny\r\n").await;
    type_in(&shell, "\u{3}").await;
    type_in(&shell, "echo fini-$((40 + 2))\r").await;
    wait_for(&mut shell, "fini-42").await;

    type_in(&shell, "exit\r").await;
    while let Some(output) = shell.output.recv().await {
        if output == ShellOutput::Exited {
            return Ok(());
        }
    }

    panic!("the connection was lost");
}
