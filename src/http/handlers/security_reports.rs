//! The security of every server on one page.

use laravel::prelude::*;
use laravel::task;
use laravel::view::View;

use crate::http::pages::security_report;
use crate::services::security_audit;
use crate::support::rights::Rights;

#[laravel::query]
pub struct Filters {
    group: Option<i64>,
}

pub async fn index(rights: Rights, Query(filters): Query<Filters>) -> laravel::Result<View> {
    security_report::fleet(&rights, filters.group).await
}

/// Check every server of the page, without making anybody wait for it.
pub async fn store(rights: Rights, Query(filters): Query<Filters>) -> laravel::Result<Redirect> {
    let mut servers = security_report::servers(&rights, filters.group).await?;
    servers.retain(security_audit::is_possible);

    if !servers.is_empty() {
        security_audit::announce(&servers).await?;
        task::background(security_audit::run_all(servers))?;
    }

    Ok(Redirect::back())
}
