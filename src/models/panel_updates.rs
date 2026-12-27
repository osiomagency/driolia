use laravel::model::{create, model};
use laravel::time::Timestamp;

/// Whether the panel looks for its own new versions, what it found, and whether the agents follow: a single row.
#[model(table = "panel_updates")]
pub struct PanelUpdates {
    pub id: i64,
    pub is_enabled: bool,
    /// Whether the agents install the version that comes with the panel on their own.
    pub updates_agents: bool,
    /// The newest published version, for example "0.3.0", whether it is installed or not.
    pub latest_version: Option<String>,
    /// The last time that GitHub answered.
    pub checked_at: Option<Timestamp>,
    /// Why the last try failed, or none when it worked.
    pub error: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl PanelUpdates {
    /// None until the first check, or until somebody changes the setting.
    pub async fn current() -> laravel::Result<Option<Self>> {
        Self::query().order_by(Self::id).first().await
    }

    pub async fn current_or_new() -> laravel::Result<Self> {
        match Self::current().await? {
            Some(updates) => Ok(updates),
            None => {
                create!(PanelUpdates {
                    is_enabled: true,
                    updates_agents: true
                })
                .await
            }
        }
    }
}
