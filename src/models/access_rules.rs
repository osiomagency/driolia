use ipnet::IpNet;
use laravel::db::Json;
use laravel::model::model;
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::support::networks;

/// What everybody needs to sign in, at least.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum SignInLevel {
    /// A password is enough.
    #[default]
    Password,
    /// A second step as well: a passkey, or a password and a code.
    TwoSteps,
    /// Only a passkey opens the panel.
    Passkey,
}

/// The rules that hold for every account of the panel: a single row, missing until somebody changes one.
#[model(table = "access_rules")]
pub struct AccessRules {
    pub id: i64,
    pub sign_in: SignInLevel,
    /// How long a session may stay unused.
    pub idle_minutes: i64,
    /// Addresses and CIDR blocks the panel answers to, every address when there are none.
    #[default]
    pub allowed_networks: Json<Vec<String>>,
    pub warns_of_new_devices: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl AccessRules {
    pub const DEFAULT_IDLE_MINUTES: i64 = 720;

    /// None while the panel still has its first rules, those of the migration.
    pub async fn current() -> laravel::Result<Option<Self>> {
        Self::query().order_by(Self::id).first().await
    }

    pub async fn sign_in_level() -> laravel::Result<SignInLevel> {
        Ok(Self::current().await?.map(|rules| rules.sign_in).unwrap_or_default())
    }

    pub async fn idle_limit() -> laravel::Result<i64> {
        Ok(in_force()
            .await?
            .map_or(Self::DEFAULT_IDLE_MINUTES, |rules| rules.idle_minutes))
    }

    pub async fn warn_of_new_devices() -> laravel::Result<bool> {
        Ok(in_force().await?.is_none_or(|rules| rules.warns_of_new_devices))
    }

    /// The only addresses the panel answers to, or none when it answers to all of them.
    pub async fn networks() -> laravel::Result<Vec<IpNet>> {
        Ok(in_force().await?.map_or_else(Vec::new, |rules| {
            rules
                .allowed_networks
                .iter()
                .filter_map(|network| networks::parse(network))
                .collect()
        }))
    }
}

/// Several things ask for the rules during a request: they are read once.
#[laravel::once]
async fn in_force() -> laravel::Result<Option<AccessRules>> {
    AccessRules::current().await
}
