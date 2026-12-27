//! Tells whether the scheduled collection runs. Without it the history has
//! holes and alerts only go out while somebody looks at the panel.

use laravel::cache;
use laravel::prelude::*;

const CACHE_KEY: &str = "collector-ran-at";

/// Missing a few turns is not worth a warning.
const TOLERANCE_SECONDS: i64 = 300;

pub async fn mark_as_running() -> laravel::Result<()> {
    cache::put(CACHE_KEY, laravel::now().timestamp().as_second(), 24.hours()).await?;

    Ok(())
}

pub async fn is_running() -> laravel::Result<bool> {
    let ran_at: Option<i64> = cache::get(CACHE_KEY).await?;

    Ok(ran_at.is_some_and(|ran_at| ran_at >= laravel::now().timestamp().as_second() - TOLERANCE_SECONDS))
}
