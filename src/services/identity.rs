//! How the person behind a session proved who they are, what the panel asks for at least, and
//! whether they proved it again lately.

use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::{AccessRules, Passkey, SignInLevel, User};
use crate::services::{passkeys, recovery_codes};

/// How long a proof opens what is sensitive.
pub const CONFIRMED_MINUTES: i64 = 30;

const PROOF: &str = "identity.proof";

/// Whether sensitive actions ask for a new proof. Only the tests of the rest of the panel bind `Given`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmation {
    Asked,
    Given,
}

/// What somebody just gave.
#[derive(Clone, Copy, Debug)]
pub enum Method<'a> {
    Password,
    /// The password, or an SSO provider, then the code of the application.
    Code,
    /// The same with a recovery code: what they usually give is lost.
    RecoveryCode,
    Passkey(&'a Passkey),
    /// GitHub or Google answers for them.
    Provider,
}

impl Method<'_> {
    /// For the log.
    pub fn label(self) -> String {
        match self {
            Self::Password => "Mot de passe".to_owned(),
            Self::Code => "Code de l'application".to_owned(),
            Self::RecoveryCode => "Code de secours".to_owned(),
            Self::Passkey(passkey) => format!("Clé d'accès « {} »", passkey.name),
            Self::Provider => "SSO".to_owned(),
        }
    }

    fn level(self) -> SignInLevel {
        match self {
            Self::Password | Self::Provider => SignInLevel::Password,
            Self::Code | Self::RecoveryCode => SignInLevel::TwoSteps,
            Self::Passkey(_) => SignInLevel::Passkey,
        }
    }
}

/// Kept in the session. A session opened by the « rester connecté » cookie has none: it proves nothing new.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Proof {
    user_id: i64,
    pub level: SignInLevel,
    /// Taking this passkey away closes the session.
    pub passkey_id: Option<i64>,
    /// A recovery code was used: the lost passkey may be replaced without the old one.
    pub is_recovered: bool,
    confirmed_at: Option<Timestamp>,
}

impl Proof {
    pub fn of(session: &Session, user: &User) -> Self {
        session
            .get::<Self>(PROOF)
            .filter(|proof| proof.user_id == user.id)
            .unwrap_or(Self {
                user_id: user.id,
                ..Self::default()
            })
    }

    pub fn is_recent(&self) -> bool {
        let oldest = laravel::now().timestamp() - CONFIRMED_MINUTES.minutes();

        self.confirmed_at.is_some_and(|confirmed_at| confirmed_at > oldest)
    }

    fn add(mut self, method: Method<'_>) -> Self {
        self.level = self.level.max(method.level());

        match method {
            Method::Passkey(passkey) => {
                self.passkey_id = Some(passkey.id);
                self.is_recovered = false;
            }
            Method::RecoveryCode => self.is_recovered = true,
            Method::Password | Method::Code | Method::Provider => {}
        }

        self
    }
}

/// What an account can prove who it is with.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Means {
    pub has_password: bool,
    pub has_application: bool,
    pub passkey_count: usize,
    pub recovery_code_count: usize,
}

impl Means {
    pub async fn of(user: &User) -> laravel::Result<Self> {
        Ok(Self {
            has_password: user.password.is_some(),
            has_application: user.has_two_factor(),
            passkey_count: passkeys::usable(user).await?.len(),
            recovery_code_count: recovery_codes::remaining(user).len(),
        })
    }

    pub fn reach(&self, level: SignInLevel) -> bool {
        match level {
            SignInLevel::Password => true,
            SignInLevel::TwoSteps => self.has_application || self.passkey_count > 0,
            SignInLevel::Passkey => self.passkey_count > 0,
        }
    }

    /// Whether losing a device would not lock the owner of these out.
    pub fn can_do_without_password(&self) -> bool {
        self.passkey_count >= 2 || (self.passkey_count == 1 && self.recovery_code_count > 0)
    }

    pub fn without_a_passkey(self) -> Self {
        Self {
            passkey_count: self.passkey_count.saturating_sub(1),
            ..self
        }
    }

    pub fn without_application(self) -> Self {
        Self {
            has_application: false,
            ..self
        }
    }
}

/// What the page that asks for a proof can ask for, besides a passkey.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Questions {
    pub asks_password: bool,
    pub code: Option<CodeKind>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeKind {
    /// Or one of the recovery codes that come with it.
    Application,
    Recovery,
}

impl Questions {
    /// None when nothing but a passkey, or signing in again, can prove who they are.
    pub fn for_account(means: &Means, required: SignInLevel) -> Option<Self> {
        let needs_code = means.has_application || !means.has_password || required > SignInLevel::Password;
        let code = if !needs_code {
            None
        } else if means.has_application && required < SignInLevel::Passkey {
            Some(CodeKind::Application)
        } else if means.recovery_code_count > 0 {
            Some(CodeKind::Recovery)
        } else {
            return None;
        };

        Some(Self {
            asks_password: means.has_password,
            code,
        })
    }
}

/// What a session may do, by how it was opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Open,
    /// The account has what the panel asks for: it only has to show it.
    MustConfirm,
    /// The account does not have it yet, or lost it. With the level to reach.
    MustEnroll(SignInLevel),
}

/// The least this account must sign in with: the rule of the panel, or its own when it is stricter.
pub async fn required_level(user: &User) -> laravel::Result<SignInLevel> {
    if user.only_passkeys {
        return Ok(SignInLevel::Passkey);
    }

    AccessRules::sign_in_level().await
}

pub async fn access(session: &Session, user: &User) -> laravel::Result<Access> {
    let required = required_level(user).await?;
    let proof = Proof::of(session, user);

    if proof.level >= required {
        return Ok(Access::Open);
    }

    if proof.is_recovered || !Means::of(user).await?.reach(required) {
        return Ok(Access::MustEnroll(required));
    }

    Ok(Access::MustConfirm)
}

/// Whether the passkey that opened this session was taken away since.
pub async fn lost_its_passkey(session: &Session, user: &User) -> laravel::Result<bool> {
    let Some(id) = Proof::of(session, user).passkey_id else {
        return Ok(false);
    };

    Ok(!Passkey::query()
        .filter(Passkey::id.eq(id))
        .filter(Passkey::belongs_to(user))
        .exists()
        .await?)
}

/// Keep how a session was just opened. Signing in is a proof like another, except through a provider
/// when the account has something better to show.
pub async fn signed_in(session: &Session, user: &User, method: Method<'_>) -> laravel::Result<()> {
    let is_enough = match method {
        Method::Provider => !can_confirm(&Means::of(user).await?),
        _ => true,
    };
    let proof = Proof {
        user_id: user.id,
        confirmed_at: is_enough.then(|| laravel::now().timestamp()),
        ..Proof::default()
    };

    session.put(PROOF, proof.add(method));

    Ok(())
}

/// Keep that they proved again who they are.
pub fn confirmed(session: &Session, user: &User, method: Method<'_>) {
    let mut proof = Proof::of(session, user).add(method);
    proof.confirmed_at = Some(laravel::now().timestamp());

    session.put(PROOF, proof);
}

/// Keep that the account just gained this means, by showing that it works.
pub fn enrolled(session: &Session, user: &User, method: Method<'_>) {
    session.put(PROOF, Proof::of(session, user).add(method));
}

/// The session outlives the passkey it was opened with, when its owner takes it away from there.
pub fn forget_passkey(session: &Session, user: &User) {
    let mut proof = Proof::of(session, user);
    proof.passkey_id = None;

    session.put(PROOF, proof);
}

/// Whether the account has anything of its own to give. One that only signs in through a provider
/// has to go back through it.
pub fn can_confirm(means: &Means) -> bool {
    means.has_password || means.has_application || means.passkey_count > 0
}
