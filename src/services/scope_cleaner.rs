//! What to do of the scopes that name a server or a group once it is gone.

use laravel::model::update;

use crate::models::{AlertRule, CustomMetric, Dashboard, ScheduledCommand};
use crate::support::scope::{Scope, Target, names_any};

/// To call once the server or the group is deleted. What only concerned it goes with it.
pub async fn forget(gone: Target) -> laravel::Result<()> {
    for mut rule in AlertRule::query()
        .filter(names_any(AlertRule::scope, [gone]))
        .get()
        .await?
    {
        match rule.scope.without(gone) {
            Some(scope) => update!(rule { scope }).await?,
            None => {
                rule.close_problems().await?;
                rule.delete().await?;
            }
        }
    }

    for mut command in ScheduledCommand::query()
        .filter(names_any(ScheduledCommand::scope, [gone]))
        .get()
        .await?
    {
        match command.scope.without(gone) {
            Some(scope) => update!(command { scope }).await?,
            None => command.delete().await?,
        }
    }

    for mut metric in CustomMetric::query()
        .filter(names_any(CustomMetric::scope, [gone]))
        .get()
        .await?
    {
        match metric.scope.without(gone) {
            Some(scope) => update!(metric { scope }).await?,
            None => metric.delete().await?,
        }
    }

    for mut dashboard in Dashboard::query()
        .filter(names_any(Dashboard::scope, [gone]))
        .get()
        .await?
    {
        let scope = dashboard.scope.without(gone).unwrap_or_else(Scope::everything);
        update!(dashboard { scope }).await?;
    }

    Ok(())
}
