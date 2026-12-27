use laravel::db::{Condition, Json};
use laravel::model::{BelongsTo, model};
use laravel::time::Timestamp;
use webauthn_rs::prelude::Passkey as Credential;

use crate::models::User;

/// A key that signs in without a password. The private half never leaves the device or the password
/// manager that made it: the panel only holds what verifies its signatures.
#[model]
pub struct Passkey {
    pub id: i64,
    pub user_id: i64,
    /// Chosen by its owner, to tell a phone from a laptop.
    pub name: String,
    /// In base64url, as the browsers write it.
    #[serde(skip)]
    pub credential_id: String,
    /// Its public key and its counter.
    #[serde(skip)]
    pub credential: Json<Credential>,
    /// The domain it was made for. It opens nothing anywhere else.
    pub rp_id: String,
    /// Whether it is copied to the other devices of its owner, and survives the loss of one.
    pub is_synced: bool,
    pub last_used_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub user: BelongsTo<User>,
}

impl Passkey {
    pub fn belongs_to(user: &User) -> Condition {
        Self::user_id.eq(user.id)
    }

    pub async fn of(user: &User) -> laravel::Result<Vec<Self>> {
        Self::query()
            .filter(Self::belongs_to(user))
            .order_by(Self::id)
            .get()
            .await
    }
}
