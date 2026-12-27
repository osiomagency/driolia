use laravel::auth::{Auth, Scopes};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::models::{Permission, Role, User};
use crate::support::rights::Rights;

#[derive(Serialize)]
pub struct Me {
    name: String,
    email: String,
    /// "admin", "viewer", or "custom" for a role made in the panel.
    role: &'static str,
    role_name: String,
    permissions: Vec<Permission>,
    /// The only groups whose servers it sees, or null when it sees every server.
    server_group_ids: Option<Vec<i64>>,
    token: Option<Token>,
}

#[derive(Serialize)]
struct Token {
    name: String,
    scopes: Scopes,
    expires_at: Option<Timestamp>,
}

/// Whose token it is and what it opens: the first thing to call when nothing works.
pub async fn show(auth: Auth<User>, rights: Rights) -> laravel::Result<Json<Me>> {
    let user = auth.user().await?.or_abort(401)?;
    let token = auth.token().await?.map(|token| Token {
        name: token.name,
        scopes: token.scopes,
        expires_at: token.expires_at,
    });

    Ok(Json(Me {
        name: user.name,
        email: user.email,
        role: Role::key(user.role_id),
        permissions: rights.permissions().to_vec(),
        server_group_ids: rights.group_ids().map(|ids| ids.iter().copied().collect()),
        role_name: rights.role_name,
        token,
    }))
}
