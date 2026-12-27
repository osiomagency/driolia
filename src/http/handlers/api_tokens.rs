//! The keys other programs read the panel with, through the API.

use laravel::auth::{Authenticated, PersonalAccessToken};
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::invalid;
use laravel::view::View;
use serde::{Deserialize, Serialize};

use crate::http::middleware::has_full_api_access;
use crate::models::User;
use crate::support::rights::Rights;

/// Opens what every account of the panel can see.
pub const STATE_SCOPE: &str = "state";

/// Opens the rest: commands, logs and settings.
pub const FULL_SCOPE: &str = "full";

const LIFETIMES: [(i64, &str); 4] = [(30, "30 jours"), (90, "90 jours"), (365, "1 an"), (0, "Jamais")];

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    State,
    Full,
}

impl Access {
    const ALL: [Self; 2] = [Self::State, Self::Full];

    fn label(self) -> &'static str {
        match self {
            Self::State => "État des serveurs seulement",
            Self::Full => "Tout ce que ton rôle permet : commandes, journaux et réglages",
        }
    }

    fn scopes(self) -> &'static [&'static str] {
        match self {
            Self::State => &[STATE_SCOPE],
            Self::Full => &[STATE_SCOPE, FULL_SCOPE],
        }
    }
}

#[laravel::input]
#[validate(authenticated)]
pub struct NewToken {
    #[validate(
        required.message("Donne un nom à ce jeton."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    name: String,
    #[validate(required.message("Choisis un accès."), invalid = "Choisis un accès.")]
    access: Access,
    /// In days, 0 for a token that never expires.
    #[validate(required.message("Choisis une durée."), invalid = "Choisis une durée.")]
    lifetime: i64,
}

#[derive(Serialize)]
struct TokenRow {
    id: i64,
    name: String,
    is_full: bool,
    is_expired: bool,
    created_at: Timestamp,
    last_used_at: Option<Timestamp>,
    expires_at: Option<Timestamp>,
}

pub async fn index(Authenticated(user): Authenticated<User>, rights: Rights) -> laravel::Result<View> {
    let now = laravel::now().timestamp();
    let tokens: Vec<_> = PersonalAccessToken::of(&user)
        .await?
        .into_iter()
        .map(|token| TokenRow {
            id: token.id,
            is_full: token.can(FULL_SCOPE),
            is_expired: token.expires_at.is_some_and(|expires_at| expires_at <= now),
            name: token.name,
            created_at: token.created_at,
            last_used_at: token.last_used_at,
            expires_at: token.expires_at,
        })
        .collect();
    let accesses: Vec<_> = Access::ALL
        .into_iter()
        .filter(|access| *access == Access::State || has_full_api_access(&rights))
        .map(|access| (access, access.label()))
        .collect();

    Ok(view(
        "api-tokens.index",
        data! {
            tokens,
            accesses,
            lifetimes => LIFETIMES,
            api_url => laravel::url::to("/api/v1"),
        },
    ))
}

pub async fn store(
    Authenticated(user): Authenticated<User>,
    rights: Rights,
    Valid(form): Valid<NewToken>,
) -> laravel::Result<Redirect> {
    if form.access == Access::Full && !has_full_api_access(&rights) {
        invalid!(access => "Ton rôle ne permet rien de plus que l'état des serveurs.");
    }

    if !LIFETIMES.iter().any(|(days, _)| *days == form.lifetime) {
        invalid!(lifetime => "Choisis une durée.");
    }

    let mut token = PersonalAccessToken::create(&user, &form.name).scopes(form.access.scopes());

    if form.lifetime > 0 {
        token = token.expires_in((form.lifetime * 24).hours());
    }

    let token = token.await?;

    Ok(redirect!(index)
        .with("status", format!("Jeton « {} » créé.", form.name))
        .with("api_token", token.plain_text()))
}

pub async fn destroy(Authenticated(user): Authenticated<User>, Params(id): Params<i64>) -> laravel::Result<Redirect> {
    let token = PersonalAccessToken::find(&user, id).await?.or_abort(404)?;
    token.revoke().await?;

    Ok(redirect!(index).with("status", format!("Jeton « {} » révoqué.", token.name)))
}
