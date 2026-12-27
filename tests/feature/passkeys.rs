//! Making passkeys and signing in with them, with keys that really sign.

use laravel::auth::TwoFactorCredentials;
use laravel::auth::events::LoggedIn;
use laravel::event;
use laravel::model::{create, update};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::{Value, json};

use app::models::{AccessEvent, AccessEventKind, Passkey, User};
use app::services::passkeys::{Site, Unavailable};
use app::services::recovery_codes;

use crate::authenticator::{Authenticator, decode, encode};

const REFUSED: &str = "Cette clé d'accès n'a pas été acceptée. Réessaie, ou connecte-toi autrement.";

fn app_at_an_ip_address() -> Application {
    app::testing::configure()
        .with_envs([("APP_URL", "http://127.0.0.1:8000")])
        .create()
}

fn app_with_allow_list() -> Application {
    app::testing::configure()
        .with_envs([("PANEL_ALLOWED_EMAILS", "noa@example.com")])
        .create()
}

async fn noa() -> laravel::Result<User> {
    create!(User::factory() { email: "noa@example.com" }).await
}

/// The reasons of the refusals, in order. The log groups those that follow each other.
async fn refusals() -> laravel::Result<Vec<String>> {
    Ok(AccessEvent::query()
        .filter(AccessEvent::kind.eq(AccessEventKind::Refused))
        .order_by(AccessEvent::id)
        .get()
        .await?
        .into_iter()
        .flat_map(|event| std::iter::repeat_n(event.detail.unwrap_or_default(), event.attempts as usize))
        .collect())
}

fn assert_refused(response: &TestResponse) {
    response
        .assert_status(422)
        .assert_exact_json(json!({ "message": REFUSED }))
        .assert_guest();
}

async fn ask(app: &Application) -> (TestResponse, Value) {
    let challenge = app.post("/login/passkey/challenge").await;
    let options = challenge.assert_ok().json();

    (challenge, options)
}

async fn answer(app: &Application, session: &TestResponse, answer: &Value) -> TestResponse {
    app.post("/login/passkey").with_cookies_from(session).json(answer).await
}

#[laravel::test]
async fn a_passkey_opens_the_panel_without_anything_typed(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    phone.is_synced = true;
    let passkey = phone.enroll(&app, &user, "iPhone").await?;
    assert!(passkey.is_synced);
    assert_eq!(passkey.rp_id, "localhost");
    assert!(passkey.last_used_at.is_none());

    let response = phone.sign_in(&app).await;
    response
        .assert_ok()
        .assert_exact_json(json!({ "redirect": "http://localhost:8000" }))
        .assert_authenticated_as(&user);
    app.get("/").with_cookies_from(&response).await.assert_ok();

    assert!(Passkey::find_or_fail(passkey.id).await?.last_used_at.is_some());
    let events: Vec<_> = AccessEvent::query()
        .order_by(AccessEvent::id)
        .get()
        .await?
        .into_iter()
        .map(|event| (event.kind, event.detail.unwrap_or_default()))
        .collect();
    assert_eq!(
        events,
        [
            (AccessEventKind::PasskeyAdded, "iPhone".to_owned()),
            (AccessEventKind::SignedIn, "Clé d'accès « iPhone »".to_owned()),
        ]
    );

    Ok(())
}

#[laravel::test]
async fn the_browser_is_asked_for_a_verified_and_discoverable_key(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;

    let options = app.post("/account/passkeys/challenge").acting_as(&user).await.json();
    let selection = &options["publicKey"]["authenticatorSelection"];
    assert_eq!(selection["residentKey"], "required");
    assert_eq!(selection["requireResidentKey"], true);
    assert_eq!(selection["userVerification"], "required");
    assert_eq!(options["publicKey"]["rp"]["id"], "localhost");
    assert_eq!(
        options["publicKey"]["excludeCredentials"][0]["id"],
        encode(&phone.credential_id)
    );
    // The handle names the account to the device, without its address or its number.
    assert_eq!(decode(&options["publicKey"]["user"]["id"]), phone.user_handle);
    assert_eq!(phone.user_handle.len(), 16);

    let (_, options) = ask(&app).await;
    assert_eq!(options["publicKey"]["userVerification"], "required");
    assert_eq!(options["publicKey"]["allowCredentials"], json!([]));
    assert_eq!(decode(&options["publicKey"]["challenge"]).len(), 32);

    Ok(())
}

#[laravel::test]
async fn it_replaces_the_code_of_the_application(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() {
        email: "noa@example.com",
        two_factor: &TwoFactorCredentials::generate()?,
    })
    .await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;

    phone.sign_in(&app).await.assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test]
async fn the_session_gets_a_new_id_and_the_page_that_was_asked_for_opens(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;
    let fake = event::fake();

    let asked = app.get("/monitors").await;
    let challenge = app.post("/login/passkey/challenge").with_cookies_from(&asked).await;
    let signed = phone.sign(&challenge.json());
    let response = answer(&app, &asked, &signed).await;

    response
        .assert_ok()
        .assert_json_path("redirect", "http://localhost:8000/monitors");
    let id = |response: &TestResponse| {
        response
            .cookie("driolia_session")
            .or_else(|| response.cookie("laravel_session"))
    };
    assert_ne!(id(&asked), id(&response));
    fake.assert_dispatched::<LoggedIn<User>>();

    Ok(())
}

#[laravel::test]
async fn a_challenge_is_used_once(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;

    let (session, options) = ask(&app).await;
    let signed = phone.sign(&options);
    answer(&app, &session, &signed).await.assert_authenticated_as(&user);

    // The same answer, then a new signature of the same challenge, from the session that asked.
    assert_refused(&answer(&app, &session, &signed).await);
    assert_refused(&answer(&app, &session, &phone.sign(&options)).await);
    // And in a session that was asked something else, or nothing.
    let (other, _) = ask(&app).await;
    assert_refused(&answer(&app, &other, &signed).await);
    assert_refused(&app.post("/login/passkey").json(&signed).await);
    assert_eq!(refusals().await?, ["Demande expirée ou déjà utilisée"; 4]);

    Ok(())
}

#[laravel::test]
async fn a_challenge_does_not_wait_longer_than_five_minutes(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;

    let (session, options) = ask(&app).await;
    app.travel(6.minutes());
    assert_refused(&answer(&app, &session, &phone.sign(&options)).await);

    Ok(())
}

#[laravel::test]
async fn whatever_was_changed_is_refused(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;

    let flip = |answer: &mut Value, part: &str| {
        let mut bytes = decode(&answer["response"][part]);
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        answer["response"][part] = json!(encode(bytes));
    };

    for part in ["authenticatorData", "clientDataJSON", "signature", "userHandle"] {
        let (session, options) = ask(&app).await;
        let mut signed = phone.sign(&options);
        flip(&mut signed, part);
        assert_refused(&answer(&app, &session, &signed).await);
    }

    // Signed by another device that pretends to be this one.
    let mut thief = Authenticator::new();
    thief.credential_id = phone.credential_id.clone();
    thief.user_handle = phone.user_handle.clone();
    thief.counter = 100;
    assert_refused(&thief.sign_in(&app).await);

    phone.sign_in(&app).await.assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test]
async fn another_site_or_another_port_cannot_use_it(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;

    for origin in [
        "http://localhost:8010",
        "https://localhost:8000",
        "https://evil.test",
        "http://localhost.evil.test:8000",
    ] {
        let mut phished = phone.clone();
        phished.origin = origin.to_owned();
        assert_refused(&phished.sign_in(&app).await);
    }

    let mut phished = phone.clone();
    phished.rp_id = "evil.test".to_owned();
    assert_refused(&phished.sign_in(&app).await);
    assert_eq!(refusals().await?, ["Clé d'accès d'un autre site"; 5]);

    // The address comes from the settings of the panel, not from what the visitor sends.
    let (session, options) = ask(&app).await;
    phone.origin = "https://evil.test".to_owned();
    let signed = phone.sign(&options);
    let response = app
        .post("/login/passkey")
        .with_cookies_from(&session)
        .header("x-forwarded-host", "evil.test")
        .json(signed)
        .await;
    assert_refused(&response);

    Ok(())
}

#[laravel::test]
async fn it_needs_the_fingerprint_the_face_or_the_pin(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;

    phone.verifies_user = false;
    assert_refused(&phone.sign_in(&app).await);
    assert_eq!(
        refusals().await?,
        ["Clé d'accès utilisée sans empreinte, visage ni code PIN"]
    );

    // Nor is such a passkey accepted in the first place.
    let mut key = Authenticator::new();
    key.verifies_user = false;
    let challenge = app.post("/account/passkeys/challenge").acting_as(&user).await;
    let credential = key.make(&challenge.json());
    app.post("/account/passkeys")
        .acting_as(&user)
        .with_cookies_from(&challenge)
        .json(json!({ "name": "Clé USB", "credential": credential }))
        .await
        .assert_status(422)
        .assert_json_path_where("message", |message: String| message.contains("n'a pas vérifié"));
    assert_eq!(Passkey::query().count().await?, 1);

    Ok(())
}

#[laravel::test]
async fn a_counter_that_does_not_move_forward_is_refused(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;
    phone.counter = 41;
    phone.sign_in(&app).await.assert_authenticated_as(&user);

    let mut copy = phone.clone();
    copy.counter = 5;
    assert_refused(&copy.sign_in(&app).await);
    copy.counter = 41;
    assert_refused(&copy.sign_in(&app).await);
    assert_eq!(
        refusals().await?,
        ["Clé d'accès en retard sur son compteur : elle a peut-être été copiée"; 2]
    );

    phone.sign_in(&app).await.assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test]
async fn an_unknown_a_removed_and_a_deleted_passkey_get_the_same_answer(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    let mut laptop = Authenticator::new();
    let passkey = phone.enroll(&app, &user, "iPhone").await?;
    laptop.enroll(&app, &user, "Mac").await?;

    let mut stranger = Authenticator::new();
    stranger.user_handle = vec![7; 16];
    assert_refused(&stranger.sign_in(&app).await);

    app.delete(format!("/account/passkeys/{}", passkey.id))
        .acting_as(&user)
        .await
        .assert_redirect_to("/account/sign-in");
    assert_refused(&phone.sign_in(&app).await);

    user.delete().await?;
    assert_eq!(Passkey::query().count().await?, 0);
    assert_refused(&laptop.sign_in(&app).await);
    assert_eq!(refusals().await?, ["Clé d'accès inconnue"; 3]);

    Ok(())
}

#[laravel::test]
async fn hostile_answers_are_refused_without_an_error(app: Application) -> laravel::Result<()> {
    noa().await?;

    for body in [
        json!({}),
        json!({ "id": "x", "rawId": "x", "type": "public-key", "response": {} }),
        json!([1, 2, 3]),
        json!("' or 1=1 --"),
        json!({
            "id": "AAAA", "rawId": "AAAA", "type": "public-key", "extensions": {},
            "response": { "authenticatorData": "", "clientDataJSON": "", "signature": "", "userHandle": null },
        }),
    ] {
        let (session, _) = ask(&app).await;
        assert_refused(&answer(&app, &session, &body).await);
    }

    Ok(())
}

#[laravel::test(app = app_with_allow_list)]
async fn an_account_that_may_no_longer_enter_does_not(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;
    phone.sign_in(&app).await.assert_authenticated_as(&user);

    let mut user = user;
    update!(user {
        email: "autre@example.com"
    })
    .await?;
    assert_refused(&phone.sign_in(&app).await);
    assert_eq!(refusals().await?, ["Compte qui n'est plus autorisé"]);

    Ok(())
}

#[laravel::test]
async fn attempts_are_throttled_with_the_other_ways_in(app: Application) -> laravel::Result<()> {
    noa().await?;

    for _ in 0..20 {
        app.post("/login/passkey").json(json!({})).await.assert_status(422);
    }

    app.post("/login/passkey").json(json!({})).await.assert_status(429);
    app.post("/login")
        .form([("email", "noa@example.com"), ("password", "password")])
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test]
async fn a_registration_belongs_to_the_account_that_asked_for_it(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let other = User::factory().create().await?;
    let mut phone = Authenticator::new();
    let send = async |user: &User, session: &TestResponse, credential: &Value| {
        app.post("/account/passkeys")
            .acting_as(user)
            .with_cookies_from(session)
            .json(json!({ "name": "iPhone", "credential": credential }))
            .await
    };

    let challenge = app.post("/account/passkeys/challenge").acting_as(&user).await;
    let credential = phone.make(&challenge.json());
    send(&other, &challenge, &credential).await.assert_status(422);
    assert_eq!(Passkey::query().count().await?, 0);

    let challenge = app.post("/account/passkeys/challenge").acting_as(&user).await;
    let credential = phone.make(&challenge.json());
    send(&user, &challenge, &credential).await.assert_ok();
    // Once more, then the same key for somebody else.
    send(&user, &challenge, &credential).await.assert_status(422);
    let challenge = app.post("/account/passkeys/challenge").acting_as(&other).await;
    let credential = phone.make(&challenge.json());
    send(&other, &challenge, &credential).await.assert_status(422);
    assert_eq!(Passkey::query().count().await?, 1);

    Ok(())
}

#[laravel::test]
async fn a_made_up_registration_is_refused(app: Application) -> laravel::Result<()> {
    let user = noa().await?;

    for change in ["origin", "rp_id", "attestation", "garbage"] {
        let mut phone = Authenticator::new();

        match change {
            "origin" => phone.origin = "https://evil.test".to_owned(),
            "rp_id" => phone.rp_id = "evil.test".to_owned(),
            _ => {}
        }

        let challenge = app.post("/account/passkeys/challenge").acting_as(&user).await;
        let mut credential = phone.make(&challenge.json());

        match change {
            "attestation" => credential["response"]["attestationObject"] = json!(encode([0xff; 64])),
            "garbage" => credential = json!("<script>"),
            _ => {}
        }

        app.post("/account/passkeys")
            .acting_as(&user)
            .with_cookies_from(&challenge)
            .json(json!({ "name": "iPhone", "credential": credential }))
            .await
            .assert_status(422);
    }

    assert_eq!(Passkey::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn a_name_is_asked_and_escaped(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    let challenge = app.post("/account/passkeys/challenge").acting_as(&user).await;
    let credential = phone.make(&challenge.json());

    app.post("/account/passkeys")
        .acting_as(&user)
        .with_cookies_from(&challenge)
        .json(json!({ "name": "", "credential": credential }))
        .await
        .assert_status(422)
        .assert_json_path("errors.name.0", "Donne un nom à cette clé.");

    let passkey = phone.enroll(&app, &user, "<b>iPhone</b>").await?;
    app.get("/account/sign-in")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_dont_see_html("<b>iPhone</b>");

    let rename = async |name: &str| {
        app.put(format!("/account/passkeys/{}", passkey.id))
            .acting_as(&user)
            .form([("name", name)])
            .await
    };
    rename(&"a".repeat(61)).await.assert_invalid_in("passkey", &["name"]);
    rename("Téléphone").await.assert_redirect_to("/account/sign-in");
    assert_eq!(Passkey::find_or_fail(passkey.id).await?.name, "Téléphone");

    Ok(())
}

#[laravel::test]
async fn nobody_touches_the_passkeys_of_somebody_else(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let other = User::factory().create().await?;
    let passkey = Authenticator::new().enroll(&app, &user, "iPhone").await?;
    let path = format!("/account/passkeys/{}", passkey.id);

    app.put(&path)
        .acting_as(&other)
        .form([("name", "Volée")])
        .await
        .assert_not_found();
    app.delete(&path).acting_as(&other).await.assert_not_found();
    app.get("/account/sign-in")
        .acting_as(&other)
        .await
        .assert_dont_see("iPhone");
    assert_eq!(Passkey::find_or_fail(passkey.id).await?.name, "iPhone");

    Ok(())
}

#[laravel::test]
async fn removing_a_passkey_closes_the_sessions_it_opened(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    let mut laptop = Authenticator::new();
    let passkey = phone.enroll(&app, &user, "iPhone").await?;
    laptop.enroll(&app, &user, "Mac").await?;
    let on_the_phone = phone.sign_in(&app).await;
    let on_the_laptop = laptop.sign_in(&app).await;

    app.delete(format!("/account/passkeys/{}", passkey.id))
        .with_cookies_from(&on_the_laptop)
        .await
        .assert_redirect_to("/account/sign-in");

    app.get("/")
        .with_cookies_from(&on_the_phone)
        .await
        .assert_redirect_to("/login")
        .assert_guest();
    app.get("/").with_cookies_from(&on_the_laptop).await.assert_ok();

    Ok(())
}

#[laravel::test]
async fn the_session_that_removes_its_own_passkey_goes_on(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let mut phone = Authenticator::new();
    let passkey = phone.enroll(&app, &user, "iPhone").await?;
    let session = phone.sign_in(&app).await;

    app.delete(format!("/account/passkeys/{}", passkey.id))
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/account/sign-in");
    app.get("/").with_cookies_from(&session).await.assert_ok();

    Ok(())
}

#[laravel::test(app = app_at_an_ip_address)]
async fn an_ip_address_has_no_passkeys_and_the_page_says_why(app: Application) -> laravel::Result<()> {
    let user = noa().await?;

    app.get("/login")
        .await
        .assert_ok()
        .assert_dont_see("Se connecter avec une clé d'accès");
    app.post("/login/passkey/challenge").await.assert_not_found();
    app.get("/account/sign-in")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("Les clés d'accès ont besoin d'un nom de domaine")
        .assert_dont_see("Ajouter une clé d'accès");
    app.post("/account/passkeys/challenge")
        .acting_as(&user)
        .await
        .assert_not_found();

    Ok(())
}

#[test]
fn the_address_decides_whether_passkeys_work() {
    let site = |address| Site::at(address).map(|site| (site.rp_id.clone(), site.origin()));

    assert_eq!(
        site("https://panel.example.com/"),
        Ok(("panel.example.com".to_owned(), "https://panel.example.com".to_owned()))
    );
    assert_eq!(
        site("http://localhost:8010"),
        Ok(("localhost".to_owned(), "http://localhost:8010".to_owned()))
    );
    assert_eq!(site("https://203.0.113.7"), Err(Unavailable::BareAddress));
    assert_eq!(site("http://[::1]:8010"), Err(Unavailable::BareAddress));
    assert_eq!(site("http://panel.example.com"), Err(Unavailable::NotSecure));
    assert_eq!(site("n'importe quoi"), Err(Unavailable::NotSecure));
}

#[laravel::test]
async fn a_passkey_of_the_old_address_is_said_to_be_useless(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    app.get("/login").await.assert_dont_see("Le panel a changé d'adresse");
    let mut passkey = Authenticator::new().enroll(&app, &user, "iPhone").await?;
    update!(passkey {
        rp_id: "ancien.example.com"
    })
    .await?;

    app.get("/login").await.assert_see("Le panel a changé d'adresse");
    app.get("/account/sign-in")
        .acting_as(&user)
        .await
        .assert_see("Créée pour ancien.example.com : elle ne marche plus ici, retire-la.");
    app.delete(format!("/account/passkeys/{}", passkey.id))
        .acting_as(&user)
        .await
        .assert_redirect_to("/account/sign-in");
    assert_eq!(Passkey::query().count().await?, 0);

    Ok(())
}

#[laravel::test]
async fn recovery_codes_come_with_a_passkey_too(app: Application) -> laravel::Result<()> {
    let user = noa().await?;

    app.post("/account/two-factor/recovery-codes")
        .acting_as(&user)
        .await
        .assert_invalid(&["recovery_codes"]);

    let mut phone = Authenticator::new();
    phone.enroll(&app, &user, "iPhone").await?;
    let made = app.post("/account/two-factor/recovery-codes").acting_as(&user).await;
    made.assert_redirect_to("/account/sign-in");

    let user = User::find_or_fail(user.id).await?;
    let codes = recovery_codes::remaining(&user).to_vec();
    assert_eq!(codes.len(), 8);
    // Shown once.
    app.get("/account/sign-in")
        .acting_as(&user)
        .with_cookies_from(&made)
        .await
        .assert_see(&codes[0]);
    app.get("/account/sign-in")
        .acting_as(&user)
        .await
        .assert_see("Il te reste 8 codes de secours.")
        .assert_dont_see(&codes[0]);

    let recover = async |email: &str, password: &str, code: &str| {
        app.post("/login/recovery")
            .form([("email", email), ("password", password), ("recovery_code", code)])
            .await
    };
    let refusal = "Adresse, mot de passe ou code de secours incorrect.";

    for (email, password, code) in [
        ("noa@example.com", "mauvais", codes[0].as_str()),
        ("noa@example.com", "password", "aaaaa-bbbbb"),
        ("personne@example.com", "password", codes[0].as_str()),
    ] {
        recover(email, password, code)
            .await
            .assert_invalid_messages(&[("email", refusal)])
            .assert_guest();
    }

    recover("noa@example.com", "password", &codes[0].to_uppercase())
        .await
        .assert_redirect_to("/")
        .assert_authenticated_as(&user);
    recover("noa@example.com", "password", &codes[0])
        .await
        .assert_invalid(&["email"])
        .assert_guest();
    assert_eq!(recovery_codes::remaining(&User::find_or_fail(user.id).await?).len(), 7);

    // Five a minute, right or wrong.
    recover("noa@example.com", "mauvais", &codes[1]).await.assert_guest();
    recover("noa@example.com", "password", &codes[1])
        .await
        .assert_guest()
        .assert_invalid(&["email"]);

    Ok(())
}

#[laravel::test]
async fn the_code_of_the_application_does_not_replace_a_recovery_code(app: Application) -> laravel::Result<()> {
    let credentials = TwoFactorCredentials::generate()?;
    let user = create!(User::factory() { email: "noa@example.com", two_factor: &credentials }).await?;
    let recover = async |code: &str| {
        app.post("/login/recovery")
            .form([
                ("email", "noa@example.com"),
                ("password", "password"),
                ("recovery_code", code),
            ])
            .await
    };

    recover(&credentials.current_code()).await.assert_guest();
    recover(&credentials.recovery_codes()[0])
        .await
        .assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test]
async fn the_codes_follow_when_the_application_comes_and_goes(app: Application) -> laravel::Result<()> {
    let user = noa().await?;
    let phone = Authenticator::new().enroll(&app, &user, "iPhone").await?;
    app.post("/account/two-factor/recovery-codes").acting_as(&user).await;
    let of_the_passkey = recovery_codes::remaining(&User::find_or_fail(user.id).await?).to_vec();

    let user = User::find_or_fail(user.id).await?;
    let setup = app.post("/account/two-factor").acting_as(&user).await;
    app.put("/account/two-factor")
        .acting_as(&user)
        .with_cookies_from(&setup)
        .form([("code", setup.two_factor_code())])
        .await
        .assert_redirect_to("/account/sign-in");
    let user = User::find_or_fail(user.id).await?;
    let of_the_application = recovery_codes::remaining(&user).to_vec();
    assert_ne!(of_the_application, of_the_passkey);
    assert!(user.recovery_codes.is_none());

    app.delete("/account/two-factor").acting_as(&user).await;
    let user = User::find_or_fail(user.id).await?;
    assert!(!user.has_two_factor());
    assert_eq!(recovery_codes::remaining(&user), of_the_application);

    // Without any passkey left they open nothing.
    app.delete(format!("/account/passkeys/{}", phone.id))
        .acting_as(&user)
        .await;
    assert!(recovery_codes::remaining(&User::find_or_fail(user.id).await?).is_empty());

    Ok(())
}
