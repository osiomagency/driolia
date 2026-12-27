//! The accounts that can use the panel. Whoever manages them never gets, nor gives, more rights than their own.

use std::collections::HashMap;

use laravel::auth::{Authenticated, Passwords};
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::validation::invalid;
use laravel::view::View;
use serde::Serialize;

use crate::http::handlers::user_links;
use crate::models::{Dashboard, Role, User};
use crate::services::panel_access::{self, ListedEmail};
use crate::support::format;
use crate::support::rights::Rights;

#[laravel::input(fills = User)]
#[validate(authenticated)]
pub struct NewUser {
    #[validate(
        required.message("Indique le nom de la personne."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    name: String,
    #[transform(lowercase)]
    #[validate(
        required.message("Indique son adresse e-mail."),
        email.message("Cette adresse e-mail n'est pas valide."),
        max_length(255),
        unique(User::email).message("Un compte existe déjà avec cette adresse."),
        ListedEmail,
    )]
    email: String,
    #[validate(
        required.message("Choisis un rôle."),
        exists(Role::id).message("Ce rôle n'existe plus."),
        invalid = "Choisis un rôle.",
    )]
    role_id: i64,
}

#[laravel::input]
#[validate(authenticated)]
pub struct NewRole {
    #[validate(
        required.message("Choisis un rôle."),
        exists(Role::id).message("Ce rôle n'existe plus."),
        invalid = "Choisis un rôle.",
    )]
    role_id: i64,
}

#[derive(Serialize)]
struct UserRow {
    id: i64,
    is_current: bool,
    /// Whether the person looking at the page may change this account.
    is_manageable: bool,
    last_login: String,
    name: String,
    email: String,
    role_id: i64,
    role_name: String,
    has_two_factor: bool,
}

impl UserRow {
    fn new(user: User, current: &User, own: &Rights, of_role: &Rights) -> Self {
        let last_login = if user.can_sign_in() {
            user.last_login_at.map_or_else(|| "jamais".to_owned(), format::ago)
        } else {
            "mot de passe à choisir".to_owned()
        };

        Self {
            id: user.id,
            is_current: user.id == current.id,
            is_manageable: user.id != current.id && own.include(of_role),
            last_login,
            role_id: user.role_id,
            role_name: of_role.role_name.clone(),
            has_two_factor: user.has_two_factor(),
            name: user.name,
            email: user.email,
        }
    }
}

pub async fn index(Authenticated(current): Authenticated<User>, own: Rights) -> laravel::Result<View> {
    let roles = Role::query().with(Role::server_groups).order_by(Role::id).get().await?;
    let rights: HashMap<i64, Rights> = roles.iter().map(|role| (role.id, Rights::from_role(role))).collect();
    let users: Vec<_> = User::query()
        .order_by(User::name)
        .get()
        .await?
        .into_iter()
        .map(|user| {
            let of_role = &rights[&user.role_id];

            UserRow::new(user, &current, &own, of_role)
        })
        .collect();
    let roles: Vec<_> = roles
        .into_iter()
        .filter(|role| own.include(&rights[&role.id]))
        .map(|role| (role.id, role.name))
        .collect();

    Ok(view(
        "users.index",
        data! { users, roles, default_role_id => Role::VIEWER },
    ))
}

/// Add an account without a password, and show the link that lets its owner choose one.
pub async fn store(
    Authenticated(current): Authenticated<User>,
    passwords: Passwords<User>,
    Valid(form): Valid<NewUser>,
) -> laravel::Result<Redirect> {
    let user = panel_access::changing_accounts(async || {
        ensure_may_give(&Rights::now(&current).await?, form.role_id).await?;

        create!(User { ..form }).await
    })
    .await?;

    user_links::give(&passwords, &user, format!("Le compte de {} est créé.", user.name)).await
}

/// Change what an account may do. Nobody changes their own role.
pub async fn update(
    Authenticated(current): Authenticated<User>,
    user: User,
    Valid(form): Valid<NewRole>,
) -> laravel::Result<Redirect> {
    if user.id == current.id {
        laravel::abort!(403, "Tu ne peux pas changer ton propre rôle.");
    }

    let role = panel_access::changing_accounts(async || {
        let own = Rights::now(&current).await?;
        let mut user = User::find(user.id).await?.or_abort(404)?;
        ensure_manageable(&own, &user).await?;
        ensure_may_give(&own, form.role_id).await?;

        if form.role_id != Role::ADMIN {
            ensure_not_the_last_administrator(&user).await?;
        }

        update!(user { role_id: form.role_id }).await?;

        Rights::read(form.role_id).await
    })
    .await?;

    Ok(Redirect::back().with("status", format!("{} : {}.", user.name, role.role_name)))
}

pub async fn destroy(Authenticated(current): Authenticated<User>, user: User) -> laravel::Result<Redirect> {
    if user.id == current.id {
        laravel::abort!(403, "Tu ne peux pas supprimer ton propre compte.");
    }

    let status = format!("Le compte de {} est supprimé.", user.name);

    panel_access::changing_accounts(async || {
        let user = User::find(user.id).await?.or_abort(404)?;
        ensure_manageable(&Rights::now(&current).await?, &user).await?;
        ensure_not_the_last_administrator(&user).await?;

        // Nobody could open them any more. The shared ones stay, for those who use them.
        Dashboard::query()
            .filter(Dashboard::user_id.eq(user.id))
            .filter(Dashboard::is_shared.eq(false))
            .delete()
            .await?;

        user.delete().await
    })
    .await?;

    Ok(Redirect::back().with("status", status))
}

/// Refuses to touch an account that can do something its manager cannot.
pub(super) async fn ensure_manageable(own: &Rights, user: &User) -> laravel::Result<()> {
    if !own.include(&Rights::read(user.role_id).await?) {
        laravel::abort!(403, "Ce compte a plus de droits que le tien.");
    }

    Ok(())
}

async fn ensure_may_give(own: &Rights, role_id: i64) -> laravel::Result<()> {
    if !own.include(&Rights::read(role_id).await?) {
        invalid!(role_id => "Tu ne peux pas donner plus de droits que les tiens.");
    }

    Ok(())
}

async fn ensure_not_the_last_administrator(user: &User) -> laravel::Result<()> {
    if user.is_admin() && !panel_access::has_another_administrator(user).await? {
        laravel::abort!(403, "Il doit rester un administrateur qui peut se connecter.");
    }

    Ok(())
}
