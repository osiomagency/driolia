//! The groups that sort the servers in the sidebar, on the dashboard and in the group command.

use laravel::db;
use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::view::View;
use serde::Serialize;

use crate::http::handlers::server_maintenances::DURATIONS;
use crate::models::{AlertRule, CustomMetric, ScheduledCommand, Server, ServerGroup};
use crate::services::scope_cleaner;
use crate::support::rights::Rights;
use crate::support::scope::{Scope, Target};

#[laravel::input]
#[validate(authenticated)]
pub struct StoreGroup {
    #[validate(
        required.message("Donne un nom à ce groupe."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
        unique(ServerGroup::name).message("Un groupe porte déjà ce nom."),
    )]
    name: String,
    /// The servers to put in the group. Those left out leave it.
    #[serde(default)]
    servers: Vec<i64>,
}

#[laravel::input]
#[validate(authenticated)]
pub struct UpdateGroup {
    #[validate(
        required.message("Donne un nom à ce groupe."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
        unique(ServerGroup::name, ignore = route).message("Un groupe porte déjà ce nom."),
    )]
    name: String,
    #[serde(default)]
    servers: Vec<i64>,
}

#[derive(Serialize)]
struct GroupRow {
    id: i64,
    name: String,
    servers: Vec<String>,
}

#[derive(Serialize)]
struct Candidate {
    id: i64,
    name: String,
    is_member: bool,
    /// The other group it would leave.
    other_group: Option<String>,
}

pub async fn index(rights: Rights) -> laravel::Result<View> {
    let groups = ServerGroup::query()
        .filter(rights.server_groups())
        .order_by(ServerGroup::name)
        .get()
        .await?;
    let servers = Server::query()
        .filter(rights.servers())
        .order_by(Server::name)
        .get()
        .await?;
    let groups: Vec<_> = groups
        .into_iter()
        .map(|group| GroupRow {
            servers: servers
                .iter()
                .filter(|server| server.server_group_id == Some(group.id))
                .map(|server| server.name.clone())
                .collect(),
            id: group.id,
            name: group.name,
        })
        .collect();

    Ok(view("server-groups.index", data! { groups }))
}

pub async fn create(rights: Rights) -> laravel::Result<View> {
    form(None, &rights).await
}

pub async fn store(Valid(input): Valid<StoreGroup>) -> laravel::Result<Redirect> {
    let group = db::transaction(async |_| {
        let group = create!(ServerGroup { name: input.name }).await?;
        set_members(&group, &input.servers).await?;

        Ok(group)
    })
    .await?;

    Ok(redirect!(index).with("status", format!("Groupe « {} » créé.", group.name)))
}

pub async fn edit(group: ServerGroup, rights: Rights) -> laravel::Result<View> {
    form(Some(group), &rights).await
}

pub async fn update(mut group: ServerGroup, Valid(input): Valid<UpdateGroup>) -> laravel::Result<Redirect> {
    db::transaction(async |_| {
        update!(group {
            name: input.name.clone()
        })
        .await?;

        set_members(&group, &input.servers).await
    })
    .await?;

    Ok(redirect!(index).with("status", format!("Groupe « {} » enregistré.", group.name)))
}

pub async fn destroy(group: ServerGroup) -> laravel::Result<Redirect> {
    let status = format!(
        "Groupe « {} » supprimé. Ses serveurs restent dans le panel.",
        group.name
    );

    let target = Target::Group(group.id);
    group.delete().await?;
    scope_cleaner::forget(target).await?;

    Ok(redirect!(index).with("status", status))
}

async fn set_members(group: &ServerGroup, servers: &[i64]) -> laravel::Result<()> {
    update!(Server::query().filter(Server::server_group_id.eq(group.id)).filter(Server::id.is_not_in(servers)) {
        server_group_id: None::<i64>,
    })
    .await?;
    update!(Server::query().filter(Server::id.is_in(servers)) {
        server_group_id: group.id,
    })
    .await?;

    Ok(())
}

async fn form(group: Option<ServerGroup>, rights: &Rights) -> laravel::Result<View> {
    let groups = ServerGroup::query().filter(rights.server_groups()).get().await?;
    let id = group.as_ref().map(|group| group.id);
    let servers = Server::query()
        .filter(rights.servers())
        .order_by(Server::name)
        .get()
        .await?;
    let members = servers
        .iter()
        .filter(|server| id.is_some() && server.server_group_id == id);
    let member_count = members.clone().count();
    let silenced_count = members.filter(|server| server.is_in_maintenance()).count();
    // What names other groups or servers too outlives this one.
    let only = Scope::group(id.unwrap_or_default());
    let rule_count = AlertRule::query().filter(AlertRule::scope.eq(&only)).count().await?;
    let scheduled_count = ScheduledCommand::query()
        .filter(ScheduledCommand::scope.eq(&only))
        .count()
        .await?;
    let metric_count = CustomMetric::query()
        .filter(CustomMetric::scope.eq(&only))
        .count()
        .await?;
    let servers: Vec<_> = servers
        .into_iter()
        .map(|server| Candidate {
            is_member: id.is_some() && server.server_group_id == id,
            other_group: groups
                .iter()
                .find(|group| server.server_group_id == Some(group.id) && id != Some(group.id))
                .map(|group| group.name.clone()),
            id: server.id,
            name: server.name,
        })
        .collect();

    Ok(view(
        "server-groups.form",
        data! { group, servers, member_count, silenced_count, rule_count, scheduled_count, metric_count, durations => DURATIONS },
    ))
}
