//! The roles made in the panel: what the accounts that have them may do, and on which servers.
//! Nobody makes, changes or deletes a role that holds more rights than their own.

use laravel::auth::Authenticated;
use laravel::db;
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::validation::invalid;
use laravel::view::View;
use serde::{Deserialize, Serialize};

use crate::models::{Permission, Role, ServerGroup, User};
use crate::services::panel_access;
use crate::support::dangerous_commands::{self, Dangerous};
use crate::support::rights::Rights;

/// Which servers a role sees.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
enum Reach {
    All,
    Groups,
}

#[laravel::input]
#[validate(authenticated)]
pub struct RoleForm {
    #[validate(
        required.message("Donne un nom à ce rôle."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    name: String,
    #[validate(required.message("Choisis les serveurs."), invalid = "Choisis les serveurs.")]
    reach: Reach,
    /// Only read when the role is limited to some groups.
    #[serde(default)]
    groups: Vec<i64>,
    #[serde(default)]
    permissions: Vec<String>,
    /// Sent along with the list of dangerous commands: with every box unticked, nothing else would tell it is there.
    #[serde(default)]
    lists_commands: bool,
    /// The dangerous commands that stay refused.
    #[serde(default)]
    refused_commands: Vec<String>,
    /// Those that this role refuses on top of them, one per line.
    added_commands: Option<String>,
}

#[laravel::input]
#[validate(authenticated)]
pub struct Replacement {
    /// The role that the accounts get instead. Needed when the role is used.
    #[validate(
        exists(Role::id).message("Ce rôle n'existe plus."),
        invalid = "Choisis un rôle.",
    )]
    replacement: Option<i64>,
}

/// What a form asks for, once checked.
struct Definition {
    name: String,
    permissions: Vec<String>,
    is_limited: bool,
    allowed_commands: Vec<String>,
    blocked_commands: Vec<String>,
    group_ids: Vec<i64>,
}

#[derive(Serialize)]
struct RoleRow {
    id: i64,
    name: String,
    /// None when it sees every server.
    groups: Option<Vec<String>>,
    /// What it allows, besides seeing the servers.
    permissions: Vec<&'static str>,
    has_every_permission: bool,
    user_count: u64,
    is_editable: bool,
}

#[derive(Serialize)]
struct Area {
    name: &'static str,
    is_panel_wide: bool,
    permissions: Vec<Choice>,
}

#[derive(Serialize)]
struct Choice {
    name: Permission,
    label: &'static str,
    description: &'static str,
    gives_full_control: bool,
    is_ticked: bool,
    /// Whether the person who fills the form has it, and so may give it.
    is_offered: bool,
}

#[derive(Serialize)]
struct Theme {
    name: &'static str,
    commands: Vec<DangerousChoice>,
}

#[derive(Serialize)]
struct DangerousChoice {
    name: &'static str,
    description: &'static str,
    /// What else it refuses, when it is more than its name.
    patterns: Vec<&'static str>,
    is_refused: bool,
    /// Whether the role of the person who fills the form may run it, and so may allow it.
    is_offered: bool,
}

pub async fn index(own: Rights) -> laravel::Result<View> {
    let mut rows = Vec::new();

    for role in Role::query().with(Role::server_groups).order_by(Role::id).get().await? {
        let rights = Rights::from_role(&role);

        rows.push(RoleRow {
            id: role.id,
            groups: rights
                .is_limited()
                .then(|| role.server_groups.iter().map(|group| group.name.clone()).collect()),
            permissions: rights
                .permissions()
                .iter()
                .map(|permission| permission.label())
                .collect(),
            has_every_permission: rights.is_admin(),
            user_count: users_of(role.id).await?,
            is_editable: !role.is_built_in() && own.include(&rights),
            name: role.name,
        });
    }

    Ok(view("roles.index", data! { roles => rows }))
}

pub async fn create(own: Rights) -> laravel::Result<View> {
    form(None, &own).await
}

pub async fn store(
    Authenticated(current): Authenticated<User>,
    Valid(input): Valid<RoleForm>,
) -> laravel::Result<Redirect> {
    let role = panel_access::changing_accounts(async || {
        let definition = define(input, None, &Rights::now(&current).await?).await?;

        db::transaction(async |_| {
            let role = create!(Role {
                name: definition.name,
                permissions: definition.permissions,
                is_limited: definition.is_limited,
                allowed_commands: definition.allowed_commands,
                blocked_commands: definition.blocked_commands,
            })
            .await?;
            role.server_groups().sync(&definition.group_ids).await?;

            Ok(role)
        })
        .await
    })
    .await?;

    Ok(redirect!(index).with("status", format!("Rôle « {} » créé.", role.name)))
}

pub async fn edit(role: Role, Authenticated(current): Authenticated<User>, own: Rights) -> laravel::Result<View> {
    ensure_editable(&role, &current, &own).await?;

    form(Some(role), &own).await
}

/// The accounts that have the role follow at once, and so do their API tokens.
pub async fn update(
    role: Role,
    Authenticated(current): Authenticated<User>,
    Valid(input): Valid<RoleForm>,
) -> laravel::Result<Redirect> {
    let role = panel_access::changing_accounts(async || {
        let mut role = Role::find(role.id).await?.or_abort(404)?;
        let (current, own) = now(&current).await?;
        ensure_editable(&role, &current, &own).await?;
        let definition = define(input, Some(&role), &own).await?;

        db::transaction(async |_| {
            update!(role {
                name: definition.name.clone(),
                permissions: definition.permissions.clone(),
                is_limited: definition.is_limited,
                allowed_commands: definition.allowed_commands.clone(),
                blocked_commands: definition.blocked_commands.clone(),
            })
            .await?;
            role.server_groups().sync(&definition.group_ids).await?;

            Ok(())
        })
        .await?;

        Ok(role)
    })
    .await?;

    Ok(redirect!(index).with("status", format!("Rôle « {} » enregistré.", role.name)))
}

pub async fn destroy(
    role: Role,
    Authenticated(current): Authenticated<User>,
    Valid(input): Valid<Replacement>,
) -> laravel::Result<Redirect> {
    let status = format!("Rôle « {} » supprimé.", role.name);

    panel_access::changing_accounts(async || {
        let role = Role::find(role.id).await?.or_abort(404)?;
        let (current, own) = now(&current).await?;
        ensure_editable(&role, &current, &own).await?;

        let is_used = users_of(role.id).await? > 0;
        let replacement = input.replacement.filter(|id| *id != role.id);

        if is_used {
            let Some(replacement) = replacement else {
                invalid!(replacement => "Choisis le rôle que ces comptes auront à la place.");
            };

            if !own.include(&Rights::read(replacement).await?) {
                invalid!(replacement => "Tu ne peux pas donner plus de droits que les tiens.");
            }
        }

        db::transaction(async |_| {
            if let Some(replacement) = replacement.filter(|_| is_used) {
                update!(User::query().filter(User::role_id.eq(role.id)) { role_id: replacement }).await?;
            }

            role.delete().await
        })
        .await
    })
    .await?;

    Ok(redirect!(index).with("status", status))
}

async fn users_of(role_id: i64) -> laravel::Result<u64> {
    User::query().filter(User::role_id.eq(role_id)).count().await
}

/// The account and its rights as they are now, not as they were when the request started.
async fn now(current: &User) -> laravel::Result<(User, Rights)> {
    let current = User::find(current.id).await?.or_abort(403)?;
    let rights = Rights::read(current.role_id).await?;

    Ok((current, rights))
}

async fn ensure_editable(role: &Role, current: &User, own: &Rights) -> laravel::Result<()> {
    if role.is_built_in() {
        laravel::abort!(403, "Ce rôle est fourni avec le panel : il ne change pas.");
    }

    if role.id == current.role_id {
        laravel::abort!(403, "Tu ne peux pas modifier ton propre rôle.");
    }

    if !own.include(&Rights::read(role.id).await?) {
        laravel::abort!(403, "Ce rôle a plus de droits que le tien.");
    }

    Ok(())
}

/// Checks what depends on the other roles, the groups and the rights of the person.
async fn define(input: RoleForm, role: Option<&Role>, own: &Rights) -> laravel::Result<Definition> {
    let is_taken = Role::query()
        .filter(Role::name.eq(&input.name))
        .filter(Role::id.ne(role.map_or(0, |role| role.id)))
        .exists()
        .await?;

    if is_taken {
        invalid!(name => "Un rôle porte déjà ce nom.");
    }

    let mut permissions = Vec::with_capacity(input.permissions.len());

    for name in &input.permissions {
        match Permission::from_name(name) {
            Some(permission) => permissions.push(permission),
            None => invalid!(permissions => "Cette permission n'existe pas."),
        }
    }

    let is_limited = input.reach == Reach::Groups;
    let mut groups = Vec::new();

    if is_limited {
        permissions.retain(|permission| !permission.is_panel_wide());
        groups = ServerGroup::query()
            .filter(ServerGroup::id.is_in(&input.groups))
            .filter(own.server_groups())
            .get()
            .await?;

        if groups.is_empty() {
            invalid!(groups => "Choisis au moins un groupe.");
        }
    }

    if permissions.iter().any(|permission| !own.can(*permission)) || (own.is_limited() && !is_limited) {
        invalid!(permissions => "Tu ne peux pas donner plus de droits que les tiens.");
    }

    let (allowed_commands, blocked_commands) = if input.lists_commands {
        let added = match dangerous_commands::parse_added(input.added_commands.as_deref().unwrap_or_default()) {
            Ok(added) => added,
            Err(reason) => invalid!(added_commands => reason),
        };

        (allowed_by(&input.refused_commands, own), added)
    } else {
        role.map(|role| (role.allowed_commands.to_vec(), role.blocked_commands.to_vec()))
            .unwrap_or_default()
    };

    if let Some(missing) = missing_from(&allowed_commands, &blocked_commands, own) {
        invalid!(added_commands => format!("« {missing} » est refusé à ton rôle : garde-le dans cette liste."));
    }

    Ok(Definition {
        name: input.name,
        allowed_commands,
        blocked_commands,
        // In the order of the enum, and once each.
        permissions: Permission::all()
            .filter(|permission| permissions.contains(permission))
            .map(|permission| permission.as_str().to_owned())
            .collect(),
        is_limited,
        group_ids: groups.into_iter().map(|group| group.id).collect(),
    })
}

/// The dangerous commands whose box was unticked, as far as this person may run them.
fn allowed_by(refused: &[String], own: &Rights) -> Vec<String> {
    Dangerous::all()
        .filter(|command| !refused.iter().any(|name| name == command.name) && is_open_to(own, command))
        .map(|command| command.name.to_owned())
        .collect()
}

fn is_open_to(own: &Rights, command: &Dangerous) -> bool {
    !command.patterns().any(|pattern| own.refuses_command(pattern))
}

/// The first command that the person may not run, and that the role would not refuse.
fn missing_from<'a>(allowed: &[String], blocked: &[String], own: &'a Rights) -> Option<&'a str> {
    own.refused_commands().iter().map(String::as_str).find(|refused| {
        !blocked.iter().any(|pattern| pattern == refused)
            && !Dangerous::all()
                .filter(|command| !allowed.iter().any(|name| name == command.name))
                .any(|command| command.patterns().any(|pattern| pattern == *refused))
    })
}

async fn form(role: Option<Role>, own: &Rights) -> laravel::Result<View> {
    let rights = match &role {
        Some(role) => Some(Rights::read(role.id).await?),
        None => None,
    };
    let areas = Permission::AREAS.map(|(name, permissions)| Area {
        name,
        is_panel_wide: permissions.iter().all(|permission| permission.is_panel_wide()),
        permissions: permissions
            .iter()
            .map(|permission| Choice {
                name: *permission,
                label: permission.label(),
                description: permission.description(),
                gives_full_control: permission.gives_full_control(),
                is_ticked: rights.as_ref().is_some_and(|rights| rights.can(*permission)),
                is_offered: own.can(*permission),
            })
            .collect(),
    });
    let themes = dangerous_commands::THEMES.map(|(name, commands)| Theme {
        name,
        commands: commands
            .iter()
            .map(|command| DangerousChoice {
                name: command.name,
                description: command.description,
                patterns: command.patterns().filter(|pattern| *pattern != command.name).collect(),
                is_refused: role
                    .as_ref()
                    .is_none_or(|role| !role.allowed_commands.iter().any(|name| name == command.name)),
                is_offered: is_open_to(own, command),
            })
            .collect(),
    });
    // A new role starts with what its author is refused, which it could not leave out.
    let added_commands = match &role {
        Some(role) => role.blocked_commands.to_vec(),
        None => missing_commands(own),
    };
    let chosen = rights.as_ref().and_then(Rights::group_ids);
    let groups: Vec<_> = ServerGroup::query()
        .filter(own.server_groups())
        .order_by(ServerGroup::name)
        .get()
        .await?
        .into_iter()
        .map(|group| {
            let is_chosen = chosen.is_some_and(|ids| ids.contains(&group.id));

            (group.id, group.name, is_chosen)
        })
        .collect();
    let user_count = match &role {
        Some(role) => users_of(role.id).await?,
        None => 0,
    };

    Ok(view(
        "roles.form",
        data! {
            is_limited => rights.as_ref().is_some_and(Rights::is_limited),
            role => role.as_ref().map(|role| (role.id, role.name.clone())),
            replacements => replacements(role.as_ref(), own).await?,
            default_role_id => Role::VIEWER,
            areas,
            themes,
            added_commands => added_commands.join("\n"),
            groups,
            user_count,
        },
    ))
}

/// What the role of the person refuses besides the dangerous commands.
fn missing_commands(own: &Rights) -> Vec<String> {
    own.refused_commands()
        .iter()
        .filter(|refused| {
            !Dangerous::all().any(|command| command.patterns().any(|pattern| pattern == refused.as_str()))
        })
        .cloned()
        .collect()
}

/// The other roles, as far as this person may give them.
async fn replacements(role: Option<&Role>, own: &Rights) -> laravel::Result<Vec<(i64, String)>> {
    let Some(role) = role else {
        return Ok(Vec::new());
    };

    Ok(Role::query()
        .with(Role::server_groups)
        .filter(Role::id.ne(role.id))
        .order_by(Role::id)
        .get()
        .await?
        .into_iter()
        .filter(|other| own.include(&Rights::from_role(other)))
        .map(|other| (other.id, other.name))
        .collect())
}
