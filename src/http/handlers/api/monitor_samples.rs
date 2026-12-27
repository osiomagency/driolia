use laravel::pagination::CursorPaginator;
use laravel::prelude::*;

use super::samples::{self, Filters, Sample};
use crate::models::Monitor;

pub async fn index(
    monitor: Monitor,
    Query(filters): Query<Filters>,
    request: Request,
) -> laravel::Result<Json<CursorPaginator<Sample>>> {
    samples::of((&monitor).into(), &request, filters).await
}
