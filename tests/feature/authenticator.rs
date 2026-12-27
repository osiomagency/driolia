//! A phone in software: it makes passkeys and signs with them for real, and can be told to misbehave.

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use app::models::{Passkey, User};

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const HAS_CREDENTIAL: u8 = 0x40;

#[derive(Clone)]
pub struct Authenticator {
    key: SigningKey,
    pub credential_id: Vec<u8>,
    /// Given by the panel when the passkey is made.
    pub user_handle: Vec<u8>,
    pub counter: u32,
    pub origin: String,
    pub rp_id: String,
    pub verifies_user: bool,
    pub is_synced: bool,
}

impl Authenticator {
    pub fn new() -> Self {
        Self {
            key: SigningKey::from_slice(laravel::str::random(32).as_bytes()).unwrap(),
            credential_id: laravel::str::random(32).into_bytes(),
            user_handle: Vec::new(),
            counter: 0,
            origin: "http://localhost:8000".to_owned(),
            rp_id: "localhost".to_owned(),
            verifies_user: true,
            is_synced: false,
        }
    }

    /// Answers `navigator.credentials.create()`.
    pub fn make(&mut self, options: &Value) -> Value {
        self.user_handle = decode(&options["publicKey"]["user"]["id"]);

        let mut data = self.data(HAS_CREDENTIAL);
        data.extend([0; 16]);
        data.extend(u16::try_from(self.credential_id.len()).unwrap().to_be_bytes());
        data.extend(&self.credential_id);
        data.extend(self.public_key());

        // {"fmt": "none", "attStmt": {}, "authData": data}, in CBOR.
        let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x59".to_vec();
        attestation.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        attestation.extend(data);

        json!({
            "id": encode(&self.credential_id),
            "rawId": encode(&self.credential_id),
            "type": "public-key",
            "extensions": {},
            "response": {
                "attestationObject": encode(attestation),
                "clientDataJSON": encode(self.client_data("webauthn.create", options)),
            },
        })
    }

    /// Answers `navigator.credentials.get()`.
    pub fn sign(&mut self, options: &Value) -> Value {
        self.counter += 1;

        let data = self.data(0);
        let client_data = self.client_data("webauthn.get", options);
        let mut signed = data.clone();
        signed.extend(Sha256::digest(&client_data));
        let signature: Signature = self.key.sign(&signed);

        json!({
            "id": encode(&self.credential_id),
            "rawId": encode(&self.credential_id),
            "type": "public-key",
            "extensions": {},
            "response": {
                "authenticatorData": encode(data),
                "clientDataJSON": encode(client_data),
                "signature": encode(signature.to_der().as_bytes()),
                "userHandle": encode(&self.user_handle),
            },
        })
    }

    /// Give the account a passkey of this device, through the panel.
    pub async fn enroll(&mut self, app: &Application, user: &User, name: &str) -> laravel::Result<Passkey> {
        let challenge = app.post("/account/passkeys/challenge").acting_as(user).await;
        let credential = self.make(&challenge.assert_ok().json());

        app.post("/account/passkeys")
            .acting_as(user)
            .with_cookies_from(&challenge)
            .json(json!({ "name": name, "credential": credential }))
            .await
            .assert_ok();

        Passkey::query()
            .filter(Passkey::belongs_to(user))
            .filter(Passkey::name.eq(name))
            .first_or_fail()
            .await
    }

    /// Open the panel with this device, without typing anything.
    pub async fn sign_in(&mut self, app: &Application) -> TestResponse {
        let challenge = app.post("/login/passkey/challenge").await;
        let answer = self.sign(&challenge.assert_ok().json());

        app.post("/login/passkey")
            .with_cookies_from(&challenge)
            .json(answer)
            .await
    }

    /// Show the passkey again in a session that is already open.
    pub async fn confirm(&mut self, app: &Application, session: &TestResponse) -> TestResponse {
        let challenge = app.post("/confirm/passkey/challenge").with_cookies_from(session).await;
        let answer = self.sign(&challenge.assert_ok().json());

        app.post("/confirm/passkey")
            .with_cookies_from(session)
            .json(answer)
            .await
    }

    fn data(&self, flags: u8) -> Vec<u8> {
        let mut flags = flags | USER_PRESENT;

        if self.verifies_user {
            flags |= USER_VERIFIED;
        }

        if self.is_synced {
            flags |= BACKUP_ELIGIBLE | BACKED_UP;
        }

        let mut data = Sha256::digest(&self.rp_id).to_vec();
        data.push(flags);
        data.extend(self.counter.to_be_bytes());

        data
    }

    fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
        json!({
            "type": kind,
            "challenge": options["publicKey"]["challenge"],
            "origin": self.origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    /// {1: 2, 3: -7, -1: 1, -2: x, -3: y}: an ES256 key in COSE.
    fn public_key(&self) -> Vec<u8> {
        let point = self.key.verifying_key().to_sec1_point(false);
        let mut key = b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20".to_vec();
        key.extend(point.x().unwrap());
        key.extend(b"\x22\x58\x20");
        key.extend(point.y().unwrap());

        key
    }
}

pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode(value: &Value) -> Vec<u8> {
    BASE64_URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap()
}
