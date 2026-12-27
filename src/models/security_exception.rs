use laravel::db::Json;
use laravel::model::{BelongsTo, model};
use laravel::time::Timestamp;

use crate::models::{Server, Severity, User};

/// A weak point that somebody knows about and leaves as it is.
#[model]
pub struct SecurityException {
    pub id: i64,
    pub server_id: i64,
    /// The key of the point, see `services::security_audit::verdict`.
    pub point: String,
    /// The title it had, to name it once it is no longer found.
    pub title: String,
    /// What was accepted exactly: the accounts, the packages… The point comes back as soon as there is another one.
    #[default]
    pub subjects: Json<Vec<String>>,
    /// The point also comes back when it gets more serious.
    pub severity: Severity,
    pub reason: String,
    pub user_id: Option<i64>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub server: BelongsTo<Server>,
    #[belongs_to]
    pub user: BelongsTo<Option<User>>,
}

impl SecurityException {
    pub fn covers(&self, severity: Severity, subjects: &[String]) -> bool {
        severity <= self.severity && subjects.iter().all(|subject| self.subjects.contains(subject))
    }
}
