use laravel::prelude::*;
use laravel::validation::InvalidInput;

use crate::models::Monitor;
use crate::monitoring::monitor_checker;

/// Call the monitored target right away.
pub async fn store(mut monitor: Monitor) -> laravel::Result<Redirect> {
    if monitor_checker::check(&mut monitor).await? {
        return Ok(Redirect::back().with("status", format!("{} répond correctement.", monitor.name)));
    }

    let mut errors = InvalidInput::new();
    errors.add("connection", monitor.last_error.unwrap_or_default());

    Ok(Redirect::back().with_errors(errors))
}
