use laravel::db;
use laravel::mail;
use laravel::model::{create, update};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use app::mail::alert::AlertMail;
use app::mail::outbox::{self, PANEL_MAILER};
use app::mail::password_link::PasswordLink;
use app::models::{
    AccessEvent, AccessEventKind, ChannelSettings, ChannelType, MailSettings, NotificationChannel, Permission, Role,
    SmtpEncryption, User,
};
use app::testing::create_asking_to_confirm;

/// Hears one e-mail out, and gives back everything the panel said. `refusing` answers 5xx to that command.
async fn smtp_server(refusing: Option<(&'static str, &'static str)>) -> (i64, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = i64::from(listener.local_addr().unwrap().port());

    let heard = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = socket.into_split();
        let mut lines = BufReader::new(reader).lines();
        let mut heard = String::new();
        let mut is_body = false;
        writer.write_all(b"220 smtp.example.com\r\n").await.unwrap();

        while let Ok(Some(line)) = lines.next_line().await {
            heard.push_str(&line);
            heard.push('\n');

            let answer = match (refusing, line.split(' ').next().unwrap_or_default()) {
                (_, ".") if is_body => {
                    is_body = false;
                    "250 OK"
                }
                _ if is_body => continue,
                (Some((command, answer)), said) if command == said => answer,
                (_, "EHLO") => "250-smtp.example.com\r\n250 AUTH PLAIN",
                (_, "AUTH") => "235 OK",
                (_, "DATA") => {
                    is_body = true;
                    "354 Go"
                }
                _ => "250 OK",
            };

            if writer.write_all(format!("{answer}\r\n").as_bytes()).await.is_err() {
                break;
            }
        }

        heard
    });

    (port, heard)
}

fn form<'a>(changes: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut form = vec![
        ("host", "smtp.example.com"),
        ("port", "587"),
        ("encryption", "starttls"),
        ("username", "panel@example.com"),
        ("password", "s3cret"),
        ("from_address", "panel@example.com"),
        ("from_name", "Mon panel"),
    ];

    for (name, value) in changes {
        form.retain(|(kept, _)| kept != name);
        form.push((name, value));
    }

    form
}

async fn save(app: &Application, user: &User, changes: &[(&str, &str)]) -> TestResponse {
    app.put("/settings/mail")
        .from("/settings/mail")
        .acting_as(user)
        .form(form(changes))
        .await
}

async fn send_test(app: &Application, user: &User) -> TestResponse {
    app.post("/settings/mail/test")
        .from("/settings/mail")
        .acting_as(user)
        .form([("recipient", "noa@example.com")])
        .await
}

async fn password() -> laravel::Result<Option<String>> {
    let settings = MailSettings::query().sole().await?;

    Ok(settings.password.as_deref().cloned())
}

#[laravel::test]
async fn the_server_is_saved_encrypted_logged_and_never_shown(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;

    app.get("/settings/mail")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("Pour l'instant, aucun e-mail ne part.")
        .assert_dont_see("Envoyer un test");

    save(&app, &admin, &[])
        .await
        .assert_redirect_to("/settings/mail")
        .assert_session_has(
            "status",
            "Serveur d'e-mails enregistré. Envoie un test pour vérifier qu'il fonctionne.",
        );

    let settings = MailSettings::query().sole().await?;
    assert_eq!(
        (settings.host.as_str(), settings.port, settings.encryption),
        ("smtp.example.com", 587, SmtpEncryption::Starttls)
    );
    assert_eq!(password().await?.as_deref(), Some("s3cret"));
    let stored: Option<String> = db::table("mail_settings").value("password").await?;
    assert!(!stored.unwrap().contains("s3cret"));

    let event = AccessEvent::query().sole().await?;
    assert_eq!(event.kind, AccessEventKind::MailChanged);
    assert_eq!(event.detail.as_deref(), Some("smtp.example.com, port 587"));

    app.get("/settings/mail")
        .acting_as(&admin)
        .await
        .assert_ok()
        .assert_see("smtp.example.com")
        .assert_see("Laisse vide pour garder celui qui est enregistré.")
        .assert_see("Envoyer un test")
        .assert_dont_see("s3cret");

    Ok(())
}

#[laravel::test]
async fn the_password_is_kept_but_never_for_another_server(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let retype = "Retape le mot de passe : le serveur ou l'identifiant a changé.";

    save(&app, &admin, &[("password", "")])
        .await
        .assert_invalid_messages(&[("password", "Indique le mot de passe qui va avec cet identifiant.")]);
    save(&app, &admin, &[]).await.assert_redirect_back_without_errors();

    save(&app, &admin, &[("password", ""), ("from_name", "Alertes")])
        .await
        .assert_redirect_back_without_errors();
    assert_eq!(password().await?.as_deref(), Some("s3cret"));
    assert_eq!(MailSettings::query().sole().await?.from_name, "Alertes");

    for change in [("host", "smtp.evil.test"), ("username", "autre@example.com")] {
        save(&app, &admin, &[("password", ""), change])
            .await
            .assert_invalid_messages(&[("password", retype)]);
    }

    // Without encryption, the account would travel in clear: it is forgotten.
    save(&app, &admin, &[("encryption", "none"), ("port", "25")])
        .await
        .assert_redirect_back_without_errors();
    assert_eq!(password().await?, None);
    assert_eq!(MailSettings::query().sole().await?.username, None);

    Ok(())
}

#[laravel::test]
async fn what_cannot_be_a_server_is_refused(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let host = "Mets seulement le nom du serveur, comme smtp.exemple.fr.";
    let port = "Le port est un nombre entre 1 et 65535.";

    for (field, value, message) in [
        ("host", "https://smtp.example.com", host),
        ("host", "smtp.example.com:587", host),
        ("host", "", "Indique l'adresse du serveur."),
        ("port", "0", port),
        ("port", "70000", port),
        ("port", "abc", port),
        ("encryption", "ssl", "Choisis un chiffrement."),
        ("from_address", "panel", "Cette adresse e-mail n'est pas valide."),
    ] {
        save(&app, &admin, &[(field, value)])
            .await
            .assert_invalid_messages(&[(field, message)]);
    }

    assert_eq!(MailSettings::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn a_test_goes_through_the_saved_server(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let (port, heard) = smtp_server(None).await;
    // The form never keeps an account without encryption: this only spares the test a certificate.
    create!(MailSettings::factory() {
        host: "127.0.0.1",
        port,
        username: "panel",
        password: "s3cret".to_owned(),
        from_name: "Équipe",
    })
    .await?;

    send_test(&app, &admin)
        .await
        .assert_redirect_back_without_errors()
        .assert_session_has(
            "status",
            "Test envoyé à noa@example.com. S'il n'arrive pas, regarde dans les indésirables.",
        );

    let heard = heard.await?;
    for expected in [
        "EHLO localhost\n",
        "AUTH PLAIN AHBhbmVsAHMzY3JldA==\n",
        "MAIL FROM:<panel@example.com>",
        "RCPT TO:<noa@example.com>\n",
        "To: noa@example.com\n",
        "@example.com>\n",
        "multipart/alternative",
        "text/plain",
        "text/html",
    ] {
        assert!(heard.contains(expected), "{expected} is missing in {heard}");
    }

    Ok(())
}

#[laravel::test]
async fn a_failed_test_says_why(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let mut settings = MailSettings::factory().create().await?;

    let (closed, _) = {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        (i64::from(listener.local_addr()?.port()), listener)
    };
    let (refuses_the_account, _account) = smtp_server(Some(("AUTH", "535 5.7.8 Bad credentials"))).await;
    let (refuses_the_sender, _sender) = smtp_server(Some(("MAIL", "550 Sender not allowed"))).await;
    let (wants_an_account, _anonymous) = smtp_server(Some(("MAIL", "530 Authentication required"))).await;
    let (answers_in_clear, _plain) = smtp_server(None).await;
    let (cannot_encrypt, _clear) = smtp_server(None).await;

    for (port, encryption, message) in [
        (closed, SmtpEncryption::None, "Envoi impossible : connexion refusée"),
        (
            refuses_the_account,
            SmtpEncryption::None,
            "Le serveur d'e-mails refuse l'identifiant ou le mot de passe : 5.7.8 Bad credentials",
        ),
        (
            refuses_the_sender,
            SmtpEncryption::None,
            "Le serveur d'e-mails a répondu 550 : Sender not allowed",
        ),
        (
            wants_an_account,
            SmtpEncryption::None,
            "Le serveur d'e-mails demande un identifiant et un mot de passe.",
        ),
        (
            answers_in_clear,
            SmtpEncryption::Tls,
            "Le chiffrement choisi ne va pas avec ce port. D'habitude, c'est STARTTLS sur le port 587 et TLS sur le 465.",
        ),
        (
            cannot_encrypt,
            SmtpEncryption::Starttls,
            "Ce serveur ne propose pas STARTTLS sur ce port. Essaie TLS, ou un autre port.",
        ),
    ] {
        update!(settings {
            host: "127.0.0.1",
            port,
            encryption,
            username: "panel",
            password: "s3cret".to_owned(),
        })
        .await?;

        send_test(&app, &admin)
            .await
            .assert_invalid_messages(&[("recipient", message)]);
    }

    Ok(())
}

#[laravel::test]
async fn alerts_and_password_links_use_the_saved_server(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let admin = create!(User::factory() { email: "noa@example.com" }).await?;
    let channel = create!(NotificationChannel::factory() {
        kind: ChannelType::Email,
        settings: (ChannelSettings { target: "equipe@example.com".into(), token: None }),
    })
    .await?;
    let warning = "Régler le serveur d'e-mails";

    app.get("/channels").acting_as(&admin).await.assert_see(warning);
    assert_eq!(outbox::mailer().await?, "log");

    MailSettings::factory().create().await?;

    app.get("/channels").acting_as(&admin).await.assert_dont_see(warning);
    assert_eq!(outbox::mailer().await?, PANEL_MAILER);

    app.post(format!("/channels/{}/test", channel.id))
        .from("/channels")
        .acting_as(&admin)
        .await
        .assert_redirect_back_without_errors();
    mail.assert_sent_to::<AlertMail>("equipe@example.com");

    app.post("/logout").acting_as(&admin).await;
    app.get("/forgot-password").await.assert_see("Envoyer le lien");
    app.post("/forgot-password")
        .from("/forgot-password")
        .form([("email", "noa@example.com")])
        .await
        .assert_redirect_back_without_errors();
    mail.assert_sent_to::<PasswordLink>("noa@example.com");

    Ok(())
}

#[laravel::test]
async fn deleting_the_server_goes_back_to_the_configuration(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    MailSettings::factory().create().await?;

    app.delete("/settings/mail")
        .acting_as(&admin)
        .await
        .assert_redirect_to("/settings/mail")
        .assert_session_has("status", "Serveur d'e-mails supprimé.");

    assert_eq!(MailSettings::query().count().await?, 0);
    assert!(!outbox::is_configured().await?);
    send_test(&app, &admin)
        .await
        .assert_invalid_messages(&[("recipient", "Enregistre d'abord un serveur d'e-mails.")]);

    Ok(())
}

/// Whoever reads the e-mails of the panel can choose the password of any account, an administrator's included.
#[laravel::test]
async fn only_administrators_see_the_page(app: Application) -> laravel::Result<()> {
    let role = Role::factory()
        .allowing(&Permission::all().collect::<Vec<_>>())
        .create()
        .await?;
    let user = User::factory().with_role(&role).create().await?;

    app.get("/settings/mail").acting_as(&user).await.assert_forbidden();
    save(&app, &user, &[]).await.assert_forbidden();
    app.get("/").acting_as(&user).await.assert_dont_see("/settings/mail");
    assert_eq!(MailSettings::query().count().await?, 0);

    let admin = User::factory().create().await?;
    app.get("/").acting_as(&admin).await.assert_see("/settings/mail");

    Ok(())
}

#[laravel::test(app = create_asking_to_confirm)]
async fn the_page_asks_who_is_there(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;

    app.get("/settings/mail")
        .acting_as(&admin)
        .await
        .assert_redirect_to("/confirm");

    Ok(())
}
