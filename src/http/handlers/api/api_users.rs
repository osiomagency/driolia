use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;

use super::List;
use crate::models::{Role, User};

#[derive(Serialize)]
pub struct UserItem {
    id: i64,
    name: String,
    email: String,
    /// "admin", "viewer", or "custom" for a role made in the panel.
    role: &'static str,
    role_name: String,
    has_two_factor: bool,
    last_login_at: Option<Timestamp>,
    created_at: Timestamp,
}

pub async fn index() -> laravel::Result<Json<List<UserItem>>> {
    let users = User::query().with(User::role).order_by(User::name).get().await?;

    Ok(List::json(users.into_iter().map(|user| UserItem {
        id: user.id,
        has_two_factor: user.has_two_factor(),
        role: Role::key(user.role_id),
        role_name: user.role.name.clone(),
        name: user.name,
        email: user.email,
        last_login_at: user.last_login_at,
        created_at: user.created_at,
    })))
}
