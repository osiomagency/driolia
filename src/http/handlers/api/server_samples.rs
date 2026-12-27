use laravel::pagination::CursorPaginator;
use laravel::prelude::*;

use super::samples::{self, Filters, Sample};
use crate::models::Server;

pub async fn index(
    server: Server,
    Query(filters): Query<Filters>,
    request: Request,
) -> laravel::Result<Json<CursorPaginator<Sample>>> {
    samples::of((&server).into(), &request, filters).await
}
