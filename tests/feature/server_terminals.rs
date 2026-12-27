//! The interactive terminal, over real WebSockets. The shells are played by the tests.

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use laravel::model::{create, update};
use laravel::testing::prelude::*;
use serde_json::Value;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

use app::models::{CommandLog, Permission, Role, Server, ServerGroup, User};
use app::services::ssh::{ServerConnectionError, ShellInput, ShellOutput, ShellSize};
use app::services::terminal::{MAX_MESSAGE_BYTES, TerminalLimits};
use app::testing::{FakeShell, fake_shells};

const PATIENCE: Duration = Duration::from_secs(10);

/// The other drivers do not let a terminal ask whether its session is still open.
fn app_with_stored_sessions() -> Application {
    app::testing::configure()
        .with_env("SESSION_DRIVER", "database")
        .create()
}

fn limits() -> TerminalLimits {
    TerminalLimits {
        check_interval: Duration::from_millis(50),
        ..TerminalLimits::default()
    }
}

/// The panel listening on this machine, and the cookies of a signed-in browser.
struct Panel {
    address: SocketAddr,
    cookies: String,
}

impl Panel {
    async fn start(app: &Application, user: &User) -> laravel::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let router = app.clone().into_router();

        app.boot().await?;
        tokio::spawn(async move {
            let service = router.into_make_service_with_connect_info::<SocketAddr>();

            laravel::axum::serve(listener, service).await
        });

        let mut panel = Self {
            address,
            cookies: String::new(),
        };
        panel.cookies = panel.sign_in(app, user).await;

        Ok(panel)
    }

    /// The cookies as a browser holds them, encrypted.
    async fn sign_in(&self, app: &Application, user: &User) -> String {
        let response = app
            .post("/login")
            .form([("email", user.email.as_str()), ("password", "password")])
            .await;
        response.assert_authenticated_as(user);

        response
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|cookie| cookie.to_str().ok()?.split(';').next())
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn origin(&self) -> String {
        format!("http://{}", self.address)
    }

    async fn connect(&self, path: &str, origin: Option<&str>) -> Result<Page, tungstenite::Error> {
        let mut request = format!("ws://{}{path}", self.address).into_client_request().unwrap();
        let headers = request.headers_mut();
        headers.insert("cookie", self.cookies.parse().unwrap());
        headers.insert("accept", "application/json".parse().unwrap());

        if let Some(origin) = origin {
            headers.insert("origin", origin.parse().unwrap());
        }

        connect_async(request).await.map(|(socket, _)| Page { socket })
    }

    async fn open(&self, server: &Server) -> Page {
        let path = format!("/servers/{}/terminal?columns=120&rows=40", server.id);

        self.connect(&path, Some(&self.origin())).await.unwrap()
    }

    /// The status and the text of a refused connection.
    async fn refusal(&self, server: &Server, origin: Option<&str>) -> (u16, String) {
        let path = format!("/servers/{}/terminal", server.id);

        match self.connect(&path, origin).await {
            Err(tungstenite::Error::Http(response)) => (
                response.status().as_u16(),
                String::from_utf8_lossy(response.body().as_deref().unwrap_or_default()).into_owned(),
            ),
            Err(error) => panic!("{error}"),
            Ok(_) => panic!("the terminal was opened"),
        }
    }
}

/// What resources/js/terminal.js does.
struct Page {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl Page {
    async fn next(&mut self) -> Option<Message> {
        loop {
            match timeout(PATIENCE, self.socket.next()).await.expect("nothing came") {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(message)) => return Some(message),
                Some(Err(_)) | None => return None,
            }
        }
    }

    async fn news(&mut self) -> Value {
        match self.next().await {
            Some(Message::Text(text)) => serde_json::from_str(&text).unwrap(),
            other => panic!("not news: {other:?}"),
        }
    }

    async fn assert_opened(&mut self) {
        assert_eq!(self.news().await, json!({ "type": "opened" }));
    }

    async fn assert_closed(&mut self, message: &str) {
        assert_eq!(self.news().await, json!({ "type": "closed", "message": message }));
        assert!(!matches!(
            self.next().await,
            Some(Message::Text(_) | Message::Binary(_))
        ));
    }

    async fn type_text(&mut self, text: &str) {
        self.socket
            .send(Message::binary(text.as_bytes().to_vec()))
            .await
            .unwrap();
    }

    async fn tell(&mut self, content: Value) {
        self.socket.send(Message::text(content.to_string())).await.unwrap();
    }
}

fn typed(text: &str) -> ShellInput {
    ShellInput::Typed(text.as_bytes().to_vec().into())
}

fn printed(text: &str) -> ShellOutput {
    ShellOutput::Printed(text.as_bytes().to_vec().into())
}

async fn assert_shell_closed(mut shell: FakeShell) {
    timeout(PATIENCE, shell.output.closed())
        .await
        .expect("the shell is still open");

    while shell.input.recv().await.is_some() {}
}

/// Written once the page was told, so a moment later.
async fn closed_log() -> laravel::Result<CommandLog> {
    for _ in 0..200 {
        let log = CommandLog::query().sole().await?;

        if !log.is_running() {
            return Ok(log);
        }

        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    panic!("the end of the session was never recorded");
}

#[laravel::test]
async fn what_is_typed_reaches_the_shell_and_what_it_prints_the_page(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &user).await?;

    let mut page = panel.open(&server).await;
    let mut shell = shells.opened().await;
    page.assert_opened().await;

    assert_eq!((shell.server_id, shell.size), (server.id, ShellSize::new(120, 40)));
    assert!(CommandLog::query().sole().await?.is_running());

    page.type_text("mot-de-passe\r").await;
    page.tell(json!({ "type": "resized", "columns": 60, "rows": 20 })).await;

    assert_eq!(shell.input.recv().await, Some(typed("mot-de-passe\r")));
    assert_eq!(
        shell.input.recv().await,
        Some(ShellInput::Resized(ShellSize::new(60, 20)))
    );

    shell
        .output
        .send(printed("\u{1b}[32mœuf secret\u{1b}[0m"))
        .await
        .unwrap();
    assert_eq!(
        page.next().await,
        Some(Message::binary("\u{1b}[32mœuf secret\u{1b}[0m".as_bytes().to_vec()))
    );

    shell.output.send(ShellOutput::Exited).await.unwrap();
    page.assert_closed("Session terminée.").await;
    assert_shell_closed(shell).await;

    let log = closed_log().await?;

    assert_eq!((log.server_id, log.user_id), (server.id, Some(user.id)));
    assert_eq!(log.command, CommandLog::TERMINAL_SESSION);
    assert_eq!(log.output.as_deref(), Some("Session de 0 s. Session terminée."));
    assert_eq!(log.exit_code, Some(0));
    assert!(log.duration_ms.is_some());

    Ok(())
}

#[laravel::test]
async fn the_size_stays_within_what_a_screen_can_show(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &User::factory().create().await?).await?;

    for (query, expected) in [
        ("", ShellSize::new(80, 24)),
        ("?columns=abc&rows=-5", ShellSize::new(80, 24)),
        ("?columns=0&rows=0", ShellSize::new(2, 1)),
        ("?columns=65535&rows=65535", ShellSize::new(500, 300)),
    ] {
        let path = format!("/servers/{}/terminal{query}", server.id);
        let _page = panel.connect(&path, Some(&panel.origin())).await.unwrap();

        assert_eq!(shells.opened().await.size, expected, "{query}");
    }

    let mut page = panel.open(&server).await;
    page.assert_opened().await;
    page.tell(json!({ "type": "resized", "columns": 65535, "rows": 0 }))
        .await;
    assert_eq!(
        shells.opened().await.input.recv().await,
        Some(ShellInput::Resized(ShellSize::new(500, 1)))
    );

    Ok(())
}

#[laravel::test]
async fn a_page_that_leaves_closes_the_shell(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &user).await?;

    let mut page = panel.open(&server).await;
    page.assert_opened().await;
    drop(page);

    assert_shell_closed(shells.opened().await).await;
    assert_eq!(
        closed_log().await?.output.as_deref(),
        Some("Session de 0 s. La page a été fermée.")
    );

    Ok(())
}

#[laravel::test]
async fn a_lost_or_unreachable_server_is_explained(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &user).await?;

    let mut page = panel.open(&server).await;
    page.assert_opened().await;
    drop(shells.opened().await);
    page.assert_closed("Le serveur a coupé la connexion.").await;
    closed_log().await?.delete().await?;

    shells.fail_with(ServerConnectionError::Failed("Impossible de joindre web-1".into()));
    panel
        .open(&server)
        .await
        .assert_closed("Impossible de joindre web-1")
        .await;

    let log = closed_log().await?;
    assert_eq!(log.output.as_deref(), Some("Impossible de joindre web-1"));
    assert!(!log.succeeded());

    Ok(())
}

/// A page of another site can open a WebSocket here, and the browser sends the cookies along.
#[laravel::test]
async fn only_the_pages_of_the_panel_open_a_terminal(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &user).await?;
    let other_port = format!("http://127.0.0.1:{}", panel.address.port().wrapping_add(1));
    let look_alike = format!("{}.evil.example", panel.origin());
    let other_scheme = panel.origin().replace("http://", "https://");

    for origin in [
        None,
        Some("null"),
        Some(""),
        Some("https://evil.example"),
        Some("http://localhost"),
        Some(&other_port),
        Some(&look_alike),
        Some(&other_scheme),
    ] {
        let (status, body) = panel.refusal(&server, origin).await;

        assert_eq!(status, 403, "{origin:?}");
        assert!(
            body.contains("Un terminal ne s'ouvre que depuis les pages du panel."),
            "{body}"
        );
    }

    shells.assert_none_opened();
    assert!(!CommandLog::query().exists().await?);

    // The address of the settings, for a proxy that changes the host.
    let path = format!("/servers/{}/terminal", server.id);
    let mut page = panel.connect(&path, Some("http://localhost:8000")).await.unwrap();
    page.assert_opened().await;

    Ok(())
}

#[laravel::test]
async fn a_terminal_needs_the_permission_and_the_server(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    let server = Server::factory().create().await?;
    let without = Role::factory().allowing(&[Permission::ManageServers]).create().await?;
    let elsewhere = Role::factory()
        .allowing(&[Permission::RunCommands])
        .limited()
        .create()
        .await?;
    elsewhere
        .server_groups()
        .attach(&ServerGroup::factory().create().await?)
        .await?;

    for (user, expected) in [
        (User::factory().viewer().create().await?, 403),
        (User::factory().with_role(&without).create().await?, 403),
        (User::factory().with_role(&elsewhere).create().await?, 404),
    ] {
        let panel = Panel::start(&app, &user).await?;

        assert_eq!(panel.refusal(&server, Some(&panel.origin())).await.0, expected);
    }

    let mut stranger = Panel::start(&app, &User::factory().create().await?).await?;
    stranger.cookies = "rien=du-tout".to_owned();
    let (status, _) = stranger.refusal(&server, Some(&stranger.origin())).await;
    assert!([302, 303, 401].contains(&status), "{status}");

    shells.assert_none_opened();

    Ok(())
}

#[laravel::test]
async fn only_a_server_connected_over_ssh_has_a_terminal(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    let user = User::factory().create().await?;
    let panel = Panel::start(&app, &user).await?;

    for server in [
        Server::factory().pending().create().await?,
        Server::factory().by_agent().create().await?,
        Server::factory().by_metrics_agent().create().await?,
    ] {
        assert_eq!(panel.refusal(&server, Some(&panel.origin())).await.0, 409);
    }

    shells.assert_none_opened();

    Ok(())
}

/// How the page learns why its WebSocket was refused.
#[laravel::test]
async fn a_plain_request_says_what_is_wrong(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let url = format!("/servers/{}/terminal", Server::factory().create().await?.id);

    app.get(&url)
        .header("accept", "application/json")
        .await
        .assert_unauthorized();
    app.get(&url)
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_status(426)
        .assert_see("autorise les WebSockets");

    Ok(())
}

#[laravel::test(app = app_with_stored_sessions)]
async fn signing_out_closes_the_terminal(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    app.swap(limits());
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &user).await?;

    let mut page = panel.open(&server).await;
    let mut shell = shells.opened().await;
    page.assert_opened().await;

    // Still there after several checks.
    tokio::time::sleep(Duration::from_millis(300)).await;
    page.type_text("a").await;
    assert_eq!(shell.input.recv().await, Some(typed("a")));

    laravel::db::table("sessions").delete().await?;

    page.assert_closed("Tu n'es plus connecté au panel.").await;
    assert_shell_closed(shell).await;

    Ok(())
}

#[laravel::test(app = app_with_stored_sessions)]
async fn losing_the_right_to_the_server_closes_the_terminal(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    app.swap(limits());

    for (loss, message) in [
        ("permission", None),
        (
            "root",
            Some("Les commandes permises à ton rôle ont changé. Ouvre une nouvelle session."),
        ),
        ("scope", Some("Tu n'as plus accès à ce serveur.")),
        ("agent", Some("Tu n'as plus accès à ce serveur.")),
        ("server", Some("Tu n'as plus accès à ce serveur.")),
        ("account", Some("Ce compte n'est plus autorisé à utiliser le panel.")),
    ] {
        let mut role = Role::factory()
            .allowing(&[Permission::RunCommands, Permission::RunAsRoot])
            .create()
            .await?;
        let user = User::factory().with_role(&role).create().await?;
        let server = Server::factory().create().await?;
        let panel = Panel::start(&app, &user).await?;
        let mut page = panel.open(&server).await;
        let shell = shells.opened().await;
        page.assert_opened().await;

        match loss {
            "permission" => {
                update!(role {
                    permissions: Vec::<String>::new()
                })
                .await?
            }
            "root" => {
                update!(role {
                    permissions: vec!["run_commands".to_owned()]
                })
                .await?
            }
            "scope" => update!(role { is_limited: true }).await?,
            "agent" => {
                update!(Server::query().filter(Server::id.eq(server.id)) {
                    connection: app::models::Connection::Agent
                })
                .await?;
            }
            "server" => server.delete().await?,
            _ => user.delete().await?,
        };

        let news = page.news().await;
        assert_eq!(news["type"], "closed", "{loss}");
        if let Some(message) = message {
            assert_eq!(news["message"], message, "{loss}");
        }
        assert_shell_closed(shell).await;
    }

    Ok(())
}

#[laravel::test]
async fn a_terminal_only_opens_as_root_with_the_permission(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    let server = Server::factory().create().await?;

    for (permissions, is_limited) in [
        (&[Permission::RunCommands][..], true),
        (&[Permission::RunCommands, Permission::RunAsRoot], false),
    ] {
        let role = Role::factory().allowing(permissions).create().await?;
        let user = User::factory().with_role(&role).create().await?;
        let mut page = Panel::start(&app, &user).await?.open(&server).await;
        let shell = shells.opened().await;
        page.assert_opened().await;

        let command = shell.command.as_deref().unwrap_or_default();
        assert_eq!(command.contains("setpriv --reuid=61100"), is_limited);
        assert!(command.contains("--rcfile"));
    }

    Ok(())
}

#[laravel::test]
async fn an_account_has_a_limited_number_of_terminals(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    app.swap(TerminalLimits {
        per_account: 2,
        ..limits()
    });
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &User::factory().create().await?).await?;
    let other = Panel::start(&app, &User::factory().create().await?).await?;

    let mut first = panel.open(&server).await;
    first.assert_opened().await;
    let mut second = panel.open(&server).await;
    second.assert_opened().await;

    let refusal = "Tu as déjà 2 sessions ouvertes. Ferme une des autres pages, puis réessaie.";
    panel.open(&server).await.assert_closed(refusal).await;
    other.open(&server).await.assert_opened().await;

    let shell = shells.opened().await;
    drop(first);
    assert_shell_closed(shell).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    panel.open(&server).await.assert_opened().await;

    Ok(())
}

#[laravel::test]
async fn an_unused_terminal_is_closed_after_a_warning(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    app.swap(TerminalLimits {
        unused: Duration::from_millis(1000),
        warning: Duration::from_millis(600),
        ..limits()
    });
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &User::factory().create().await?).await?;

    let mut page = panel.open(&server).await;
    page.assert_opened().await;

    assert_eq!(page.news().await["type"], "warned");
    page.type_text(" ").await;
    // Typing starts the wait over.
    assert_eq!(page.news().await["type"], "warned");
    let closed = page.news().await;
    assert_eq!(closed["type"], "closed");
    assert!(
        closed["message"].as_str().unwrap().contains("sans rien taper"),
        "{closed}"
    );
    assert_shell_closed(shells.opened().await).await;

    Ok(())
}

#[laravel::test]
async fn a_page_that_answers_no_more_loses_its_shell(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    app.swap(TerminalLimits {
        silence: Duration::from_millis(300),
        ..limits()
    });
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &User::factory().create().await?).await?;

    let mut page = panel.open(&server).await;
    page.assert_opened().await;

    // Not read any more, so its library does not answer the pings either.
    assert_shell_closed(shells.opened().await).await;
    assert_eq!(
        closed_log().await?.output.as_deref(),
        Some("Session de 0 s. La page ne répondait plus.")
    );

    Ok(())
}

#[laravel::test]
async fn a_message_that_is_too_large_or_makes_no_sense_ends_the_session(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &User::factory().create().await?).await?;

    for message in [
        Message::binary(vec![b'x'; MAX_MESSAGE_BYTES + 1]),
        Message::text("pas du JSON"),
        Message::text(r#"{"type":"inconnu"}"#),
        Message::text(r#"{"type":"resized","columns":-1,"rows":5}"#),
        Message::text(r#"{"type":"displayed","bytes":"beaucoup"}"#),
    ] {
        let mut page = panel.open(&server).await;
        page.assert_opened().await;
        let _ = page.socket.send(message).await;

        assert_shell_closed(shells.opened().await).await;
    }

    Ok(())
}

/// A shell that prints without end waits for the page, and what is typed goes on.
#[laravel::test]
async fn a_page_receives_no_more_than_it_displays(app: Application) -> laravel::Result<()> {
    const PART: usize = 32 * 1024;
    let mut shells = fake_shells(&app);
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &User::factory().create().await?).await?;

    let mut page = panel.open(&server).await;
    page.assert_opened().await;
    let FakeShell { mut input, output, .. } = shells.opened().await;
    let endless = tokio::spawn(async move {
        let mut parts = 0;

        while let Ok(Ok(())) = timeout(
            Duration::from_millis(500),
            output.send(ShellOutput::Printed(vec![b'y'; PART].into())),
        )
        .await
        {
            parts += 1;
        }

        (parts, output)
    });

    for _ in 0..4 {
        assert!(matches!(page.next().await, Some(Message::Binary(bytes)) if bytes.len() == PART));
    }

    // Four were sent, one waits in the channel.
    let (parts, output) = endless.await.unwrap();
    assert_eq!(parts, 5);

    page.type_text("\u{3}").await;
    assert_eq!(input.recv().await, Some(typed("\u{3}")));

    page.tell(json!({ "type": "displayed", "bytes": 4 * PART })).await;
    assert!(matches!(page.next().await, Some(Message::Binary(_))));
    drop(output);
    page.assert_closed("Le serveur a coupé la connexion.").await;

    Ok(())
}

/// A server that takes nothing more must not fill the memory of the panel.
#[laravel::test]
async fn too_much_input_for_the_server_ends_the_session(app: Application) -> laravel::Result<()> {
    let mut shells = fake_shells(&app);
    let server = Server::factory().create().await?;
    let panel = Panel::start(&app, &User::factory().create().await?).await?;

    let mut page = panel.open(&server).await;
    page.assert_opened().await;
    let shell = shells.opened().await;

    for _ in 0..40 {
        if page
            .socket
            .send(Message::binary(vec![b'x'; MAX_MESSAGE_BYTES]))
            .await
            .is_err()
        {
            break;
        }
    }

    assert_shell_closed(shell).await;
    assert_eq!(
        closed_log().await?.output.as_deref(),
        Some("Session de 0 s. Trop de texte envoyé d'un coup. Pour un gros fichier, utilise scp.")
    );

    Ok(())
}

#[laravel::test]
async fn the_tab_of_the_session_offers_the_common_commands(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let root = create!(Server::factory() { name: "web-1", username: "root" }).await?;
    let other = create!(Server::factory() { username: "deploy" }).await?;

    app.get(format!("/servers/{}?tab=terminal", root.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_view_has("tab", "terminal")
        .assert_see("root@web-1")
        .assert_see("data-session-connect")
        .assert_see("df -h")
        .assert_dont_see("sudo -n");
    app.get(format!("/servers/{}?tab=terminal", other.id))
        .acting_as(&user)
        .await
        .assert_see("sudo -n apt-get update");

    Ok(())
}

#[laravel::test]
async fn a_server_with_the_agent_keeps_the_simple_commands(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().by_agent().create().await?;

    app.get(format!("/servers/{}?tab=terminal", server.id))
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see("data-session-window")
        .assert_see("Commandes courantes");

    Ok(())
}

#[laravel::test]
async fn a_session_in_progress_is_shown_as_such(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let server = Server::factory().create().await?;
    create!(CommandLog {
        server_id: server.id,
        user_id: user.id,
        command: CommandLog::TERMINAL_SESSION
    })
    .await?;

    for path in [format!("/servers/{}?tab=history", server.id), "/".to_owned()] {
        app.get(path)
            .acting_as(&user)
            .await
            .assert_ok()
            .assert_see("Session de terminal")
            .assert_see("en cours")
            .assert_dont_see("sans réponse");
    }

    Ok(())
}
