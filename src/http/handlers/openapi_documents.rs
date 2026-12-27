use laravel::prelude::*;
use serde_json::{Value, json};

/// Written by hand: tests/feature/api_docs.rs compares it with the routes and with their answers.
const DOCUMENT: &str = include_str!("../../../resources/openapi.json");

/// The description of the API, with the address of this panel for the tools that import it.
pub async fn show() -> laravel::Result<Json<Value>> {
    let mut document: Value = serde_json::from_str(DOCUMENT)?;
    document["servers"] = json!([{ "url": laravel::url::to("/api/v1") }]);

    Ok(Json(document))
}
