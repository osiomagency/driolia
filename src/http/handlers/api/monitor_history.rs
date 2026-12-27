use laravel::prelude::*;

use super::history::{self, History, Period};
use crate::models::Monitor;

pub async fn show(monitor: Monitor, Query(period): Query<Period>, request: Request) -> laravel::Result<Json<History>> {
    history::of((&monitor).into(), &request, period).await
}
