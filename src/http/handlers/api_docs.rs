use laravel::prelude::*;
use laravel::view::View;

/// Swagger UI, which reads the description served by `openapi_documents`.
pub async fn index() -> laravel::Result<View> {
    Ok(view("api-docs.index", data! {}))
}
