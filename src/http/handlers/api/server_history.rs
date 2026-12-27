use laravel::prelude::*;

use super::history::{self, History, Period};
use crate::models::Server;

pub async fn show(server: Server, Query(period): Query<Period>, request: Request) -> laravel::Result<Json<History>> {
    history::of((&server).into(), &request, period).await
}
