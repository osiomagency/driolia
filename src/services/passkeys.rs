//! Passkeys: what a browser is asked to sign, and the check of what it signed. The cryptography and
//! the formats are those of webauthn-rs, which refuses whatever comes from another site or without
//! the fingerprint, the face or the PIN of its owner.

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use laravel::cache;
use laravel::db::Json;
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::{Host, Url};
use webauthn_rs::prelude::{
    AuthenticationResult, Credential, CredentialID, DiscoverableAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, Uuid, WebauthnError, WebauthnResult,
};
use webauthn_rs::{Webauthn, WebauthnBuilder};

use crate::models::{Passkey, User};

/// How long the person has to answer the browser.
const CHALLENGE_MINUTES: i64 = 5;

/// Enough for every device of a person. Without a limit, a script could fill the table.
pub const MAX_PER_ACCOUNT: usize = 20;

const SIGN_IN: &str = "passkeys.sign_in";
const CONFIRMATION: &str = "passkeys.confirmation";
const REGISTRATION: &str = "passkeys.registration";

/// Why no passkey works at the address of the panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unavailable {
    /// Browsers tie a passkey to a domain name, never to an IP address.
    BareAddress,
    NotSecure,
}

/// The address of the panel, as `APP_URL` gives it. Nothing the visitor sends can change it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site {
    pub rp_id: String,
    url: Url,
}

impl Site {
    pub fn current() -> Result<Self, Unavailable> {
        Self::at(&laravel::config().app.url)
    }

    pub fn at(address: &str) -> Result<Self, Unavailable> {
        let url = Url::parse(address).map_err(|_| Unavailable::NotSecure)?;
        let Some(Host::Domain(domain)) = url.host() else {
            return Err(Unavailable::BareAddress);
        };
        let is_local = domain == "localhost" || domain.ends_with(".localhost");

        if url.scheme() != "https" && !(url.scheme() == "http" && is_local) {
            return Err(Unavailable::NotSecure);
        }

        Ok(Self {
            rp_id: domain.to_owned(),
            url,
        })
    }

    /// Without a path, the way a browser gives the origin of a page.
    pub fn origin(&self) -> String {
        self.url.origin().ascii_serialization()
    }

    fn webauthn(&self) -> laravel::Result<Webauthn> {
        Ok(WebauthnBuilder::new(&self.rp_id, &self.url)?
            .rp_name(&laravel::config().app.name)
            .build()?)
    }
}

/// Why a passkey was refused. For the log: the person at the keyboard only learns that it did not work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("Demande expirée ou déjà utilisée")]
    Expired,
    #[error("Clé d'accès inconnue")]
    Unknown,
    #[error("Clé d'accès d'un autre site")]
    AnotherSite,
    #[error("Clé d'accès utilisée sans empreinte, visage ni code PIN")]
    NotVerified,
    #[error("Clé d'accès en retard sur son compteur : elle a peut-être été copiée")]
    Copied,
    #[error("Signature de la clé d'accès refusée")]
    Invalid,
}

impl From<WebauthnError> for Refusal {
    fn from(error: WebauthnError) -> Self {
        match error {
            WebauthnError::MismatchedChallenge => Self::Expired,
            WebauthnError::InvalidRPOrigin | WebauthnError::InvalidRPIDHash | WebauthnError::CredentialCrossOrigin => {
                Self::AnotherSite
            }
            WebauthnError::UserNotVerified | WebauthnError::UserNotPresent => Self::NotVerified,
            WebauthnError::CredentialPossibleCompromise => Self::Copied,
            _ => Self::Invalid,
        }
    }
}

/// A refusal, and the account it is about when the passkey is known.
#[derive(Debug)]
pub struct Refused {
    pub reason: Refusal,
    pub user: Option<User>,
}

impl From<Refusal> for Refused {
    fn from(reason: Refusal) -> Self {
        Self { reason, user: None }
    }
}

/// What the browser was asked, kept in the session until it answers.
#[derive(Serialize, Deserialize)]
struct Pending<S> {
    state: S,
    challenge: String,
    user_id: Option<i64>,
    expires_at: Timestamp,
}

/// The passkeys of an account that work at the address the panel has now.
pub async fn usable(user: &User) -> laravel::Result<Vec<Passkey>> {
    let Ok(site) = Site::current() else {
        return Ok(Vec::new());
    };

    Ok(Passkey::of(user)
        .await?
        .into_iter()
        .filter(|passkey| passkey.rp_id == site.rp_id)
        .collect())
}

/// Whether the panel has passkeys, all made for another address than the one it has now.
pub async fn were_left_behind() -> laravel::Result<bool> {
    let rp_id = Site::current().map(|site| site.rp_id).unwrap_or_default();

    Ok(Passkey::query().exists().await? && !Passkey::query().filter(Passkey::rp_id.eq(rp_id)).exists().await?)
}

/// Ask for any passkey of the panel: the browser knows which ones it has, and whose they are.
pub fn ask_to_sign_in(session: &Session, site: &Site) -> laravel::Result<Value> {
    let (challenge, state) = site.webauthn()?.start_discoverable_authentication()?;

    remember(session, SIGN_IN, None, state, serde_json::to_value(challenge)?)
}

/// The account that a passkey signs in.
pub async fn sign_in(
    session: &Session,
    site: &Site,
    answer: &PublicKeyCredential,
) -> laravel::Result<Result<(User, Passkey), Refused>> {
    let Some(state) = take::<DiscoverableAuthentication>(session, SIGN_IN, None).await? else {
        return Ok(Err(Refusal::Expired.into()));
    };
    let Some(passkey) = find(answer).await? else {
        return Ok(Err(Refusal::Unknown.into()));
    };
    let user = User::find_or_fail(passkey.user_id).await?;

    Ok(match check(site, &user, &passkey, answer, state).await? {
        Ok(passkey) => Ok((user, passkey)),
        Err(reason) => Err(Refused {
            reason,
            user: Some(user),
        }),
    })
}

/// Ask for one of the passkeys of an account that is already signed in.
pub async fn ask_to_confirm(session: &Session, site: &Site, user: &User) -> laravel::Result<Value> {
    let (challenge, state) = site.webauthn()?.start_discoverable_authentication()?;
    let mut challenge = serde_json::to_value(challenge)?;
    let allowed: Vec<_> = usable(user)
        .await?
        .iter()
        .map(|passkey| json!({ "type": "public-key", "id": passkey.credential_id }))
        .collect();

    challenge["publicKey"]["allowCredentials"] = json!(allowed);

    remember(session, CONFIRMATION, Some(user), state, challenge)
}

pub async fn confirm(
    session: &Session,
    site: &Site,
    user: &User,
    answer: &PublicKeyCredential,
) -> laravel::Result<Result<Passkey, Refusal>> {
    let Some(state) = take::<DiscoverableAuthentication>(session, CONFIRMATION, Some(user)).await? else {
        return Ok(Err(Refusal::Expired));
    };
    let Some(passkey) = find(answer).await?.filter(|passkey| passkey.user_id == user.id) else {
        return Ok(Err(Refusal::Unknown));
    };

    check(site, user, &passkey, answer, state).await
}

/// Ask the browser to make a passkey for this account.
pub async fn ask_to_register(session: &Session, site: &Site, user: &User) -> laravel::Result<Value> {
    let known = usable(user)
        .await?
        .iter()
        .map(|passkey| CredentialID::from(Credential::from(passkey.credential.0.clone()).cred_id))
        .collect();
    let (challenge, state) =
        site.webauthn()?
            .start_passkey_registration(handle_of(user).await?, &user.email, &user.name, Some(known))?;
    let mut challenge = serde_json::to_value(challenge)?;

    // The library makes it optional. Without it, the passkey could not sign in before the e-mail is typed.
    challenge["publicKey"]["authenticatorSelection"]["residentKey"] = json!("required");
    challenge["publicKey"]["authenticatorSelection"]["requireResidentKey"] = json!(true);

    remember(session, REGISTRATION, Some(user), state, challenge)
}

pub async fn register(
    session: &Session,
    site: &Site,
    user: &User,
    name: &str,
    answer: &RegisterPublicKeyCredential,
) -> laravel::Result<Result<Passkey, Refusal>> {
    let Some(state) = take::<PasskeyRegistration>(session, REGISTRATION, Some(user)).await? else {
        return Ok(Err(Refusal::Expired));
    };
    let credential = match site.webauthn()?.finish_passkey_registration(answer, &state) {
        Ok(credential) => credential,
        Err(error) => return Ok(Err(error.into())),
    };
    let credential_id = BASE64_URL_SAFE_NO_PAD.encode(credential.cred_id());

    if Passkey::query()
        .filter(Passkey::credential_id.eq(&credential_id))
        .exists()
        .await?
    {
        return Ok(Err(Refusal::Invalid));
    }

    create!(Passkey {
        user_id: user.id,
        name,
        credential_id,
        is_synced: Credential::from(credential.clone()).backup_state,
        credential: Json(credential),
        rp_id: &site.rp_id,
    })
    .await
    .map(Ok)
}

/// Add or remove the passkeys of an account one at a time: what was checked before is still true when it is done.
pub async fn changing<T, F>(user: &User, change: impl FnOnce() -> F) -> laravel::Result<T>
where
    F: Future<Output = laravel::Result<T>>,
{
    cache::lock(&format!("passkeys-of:{}", user.id), 10.seconds())?
        .block(5.seconds())
        .get(change)
        .await
}

/// A random name for the account, always the same: its passkeys carry it.
async fn handle_of(user: &User) -> laravel::Result<Uuid> {
    changing(user, async || {
        let mut user = User::find_or_fail(user.id).await?;

        if let Some(handle) = user.passkey_handle.as_deref().and_then(|handle| handle.parse().ok()) {
            return Ok(handle);
        }

        let handle = Uuid::new_v4();
        update!(user {
            passkey_handle: handle.to_string()
        })
        .await?;

        Ok(handle)
    })
    .await
}

async fn find(answer: &PublicKeyCredential) -> laravel::Result<Option<Passkey>> {
    Passkey::first_where(Passkey::credential_id.eq(BASE64_URL_SAFE_NO_PAD.encode(answer.get_credential_id()))).await
}

/// Check the signature, then keep the new counter. One request at a time for each passkey: the same
/// counter must not pass twice.
async fn check(
    site: &Site,
    user: &User,
    passkey: &Passkey,
    answer: &PublicKeyCredential,
    state: DiscoverableAuthentication,
) -> laravel::Result<Result<Passkey, Refusal>> {
    let handle = answer.get_user_unique_id();

    // Left out by some keys when the browser was told which ones to use.
    if handle.is_some_and(|handle| !is_handle_of(user, handle)) {
        return Ok(Err(Refusal::Invalid));
    }

    let webauthn = site.webauthn()?;

    cache::lock(&format!("passkey:{}", passkey.id), 10.seconds())?
        .block(5.seconds())
        .get(async || {
            let Some(mut passkey) = Passkey::find(passkey.id).await? else {
                return Ok(Err(Refusal::Unknown));
            };
            let mut credential = passkey.credential.0.clone();
            let result: WebauthnResult<AuthenticationResult> =
                webauthn.finish_discoverable_authentication_v2(answer, state, &credential);
            let result = match result {
                Ok(result) => result,
                Err(error) => return Ok(Err(error.into())),
            };

            if !result.user_verified() {
                return Ok(Err(Refusal::NotVerified));
            }

            credential.update_credential(&result);
            update!(passkey {
                credential: Json(credential),
                is_synced: result.backup_state(),
                last_used_at: laravel::now(),
            })
            .await?;

            Ok(Ok(passkey))
        })
        .await
}

fn is_handle_of(user: &User, handle: &[u8]) -> bool {
    user.passkey_handle
        .as_deref()
        .and_then(|known| known.parse::<Uuid>().ok())
        .is_some_and(|known| known.as_bytes() == handle)
}

fn remember<S: Serialize>(
    session: &Session,
    purpose: &str,
    user: Option<&User>,
    state: S,
    challenge: Value,
) -> laravel::Result<Value> {
    session.put(
        purpose,
        Pending {
            state,
            challenge: challenge["publicKey"]["challenge"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            user_id: user.map(|user| user.id),
            expires_at: laravel::now().timestamp() + CHALLENGE_MINUTES.minutes(),
        },
    );

    Ok(challenge)
}

/// What was asked, once. Two requests sent together could both read it in the session: only the first
/// one to mark it in the cache goes on.
async fn take<S: DeserializeOwned>(
    session: &Session,
    purpose: &str,
    user: Option<&User>,
) -> laravel::Result<Option<S>> {
    let Some(pending) = session.pull::<Pending<S>>(purpose) else {
        return Ok(None);
    };

    if pending.expires_at <= laravel::now().timestamp() || pending.user_id != user.map(|user| user.id) {
        return Ok(None);
    }

    let is_first = cache::add(
        &format!("passkey-challenge:{}", pending.challenge),
        true,
        CHALLENGE_MINUTES.minutes(),
    )
    .await?;

    Ok(is_first.then_some(pending.state))
}
