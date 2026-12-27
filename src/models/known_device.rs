use laravel::model::model;
use laravel::time::Timestamp;

/// A browser that has already signed in to an account. It holds the token, the panel only its hash.
#[model]
pub struct KnownDevice {
    pub id: i64,
    pub user_id: i64,
    #[serde(skip)]
    pub token_hash: String,
    /// The last session opened from it, see `devices::reference`.
    pub session_reference: Option<String>,
    pub created_at: Timestamp,
    pub last_seen_at: Timestamp,
}
