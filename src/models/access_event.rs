use laravel::model::model;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum AccessEventKind {
    SignedIn,
    /// A wrong password, code or passkey.
    Refused,
    SignedOut,
    /// Proved again who they are before something sensitive.
    Confirmed,
    PasskeyAdded,
    PasskeyRemoved,
    PasswordChanged,
    TwoFactorEnabled,
    TwoFactorDisabled,
    DeviceSignedOut,
    RulesChanged,
    /// Whoever reads the e-mails of the panel can open its links to choose a password.
    MailChanged,
}

impl AccessEventKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::SignedIn => "Connexion",
            Self::Refused => "Refus",
            Self::SignedOut => "Déconnexion",
            Self::Confirmed => "Identité confirmée",
            Self::PasskeyAdded => "Clé d'accès ajoutée",
            Self::PasskeyRemoved => "Clé d'accès supprimée",
            Self::PasswordChanged => "Mot de passe changé",
            Self::TwoFactorEnabled => "Double authentification activée",
            Self::TwoFactorDisabled => "Double authentification désactivée",
            Self::DeviceSignedOut => "Appareil déconnecté",
            Self::RulesChanged => "Règles changées",
            Self::MailChanged => "Serveur d'e-mails changé",
        }
    }
}

/// Who came, how, and from where. Never what they typed.
#[model]
pub struct AccessEvent {
    pub id: i64,
    pub user_id: Option<i64>,
    /// As it was given: the account may not exist, or may be gone.
    pub email: Option<String>,
    pub kind: AccessEventKind,
    /// How they signed in, or the name of the passkey, in words to show.
    pub detail: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// The refusals of one origin share a line: how many there were, and when the last one was.
    #[default]
    pub attempts: i64,
    pub last_seen_at: Option<Timestamp>,
    /// What counts as one origin: an IPv4 address, or an IPv6 /64.
    pub ip_network: Option<String>,
    pub created_at: Timestamp,
}
