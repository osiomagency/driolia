use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::url;
use laravel::validation::{Sometimes, invalid};
use laravel::view::View;

use crate::http::pages::{dashboard, server_page};
use crate::models::{Connection, Permission, Server, ServerGroup, ServerStatus};
use crate::services::agent::install;
use crate::services::{connect_script, scope_cleaner, ssh};
use crate::support::rights::Rights;
use crate::support::scope::Target;
use crate::support::time_range::TimeRange;

#[laravel::input(fills = Server)]
#[validate(authenticated)]
pub struct StoreServer {
    /// SSH when it is not said.
    #[fill(skip)]
    #[validate(invalid = "Choisis comment connecter ce serveur.")]
    pub connection: Option<Connection>,
    #[validate(
        required.message("Donne un nom à ce serveur."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    pub name: String,
    #[validate(
        max_length(253).message("L'adresse est trop longue."),
        regex(r"\A[A-Za-z0-9.:\-]+\z")
            .message("L'adresse doit être une IP ou un nom de domaine, sans http:// ni espace."),
    )]
    pub host: Sometimes<Option<String>>,
    #[validate(
        required.message("Indique le port SSH (22 par défaut)."),
        between(1, 65535).message("Le port SSH doit être compris entre 1 et 65535."),
        invalid = "Le port SSH doit être un nombre.",
    )]
    pub port: Sometimes<i64>,
    #[validate(
        required.message("Indique l'utilisateur SSH (root par défaut)."),
        max_length(32).message("L'utilisateur SSH est trop long."),
        regex(r"\A[a-z_][a-z0-9_-]*\z")
            .message("L'utilisateur SSH doit être un nom d'utilisateur Linux valide, par exemple root ou deploy."),
    )]
    pub username: Sometimes<String>,
    #[validate(
        exists(ServerGroup::id).message("Ce groupe n'existe plus."),
        invalid = "Ce groupe n'existe plus.",
    )]
    pub server_group_id: Option<i64>,
}

impl StoreServer {
    /// Keeps a role limited to some groups from adding a server elsewhere, or from sending one there.
    fn check_group(&self, rights: &Rights) -> laravel::Result<()> {
        if !rights.reaches_group(self.server_group_id) {
            invalid!(server_group_id => "Choisis un des groupes de ton rôle.");
        }

        Ok(())
    }
}

/// The same fields may be changed later.
pub type UpdateServer = StoreServer;

/// The open tab of a server page, and the period of its charts.
#[laravel::query]
pub struct ServerPageQuery {
    #[default]
    tab: server_page::Tab,
    range: Option<TimeRange>,
}

#[laravel::auth::page(home)]
pub async fn index(rights: Rights) -> laravel::Result<View> {
    dashboard::show(&rights).await
}

pub async fn create() -> View {
    let panel_is_reachable = connect_script::is_reachable_from_servers(&url::to("/"));

    view("servers.create", data! { panel_is_reachable })
}

pub async fn store(rights: Rights, Valid(input): Valid<StoreServer>) -> laravel::Result<Redirect> {
    input.check_group(&rights)?;

    let key_pair = ssh::generate_key_pair()?;
    let connection = input.connection.unwrap_or(Connection::Ssh);
    let connect_token = (!connection.is_agent()).then(|| laravel::str::random(48));
    let server = create!(Server {
        connection,
        private_key: key_pair.private_key,
        public_key: key_pair.public_key,
        connect_token,
        status: ServerStatus::Pending,
        ..input
    })
    .await?;

    if connection.is_agent() {
        install::open_link(&server, connection).await?;
    }

    Ok(redirect!(show, &server))
}

pub async fn show(server: Server, rights: Rights, Query(query): Query<ServerPageQuery>) -> laravel::Result<View> {
    // The page that connects a server shows its one-time token.
    if server.is_pending() && !rights.can(Permission::ManageServers) {
        return Ok(view("servers.pending", data! { title => &server.name }));
    }

    if server.is_pending() {
        return server_page::connect(&server).await;
    }

    server_page::show(&server, query.tab, query.range.unwrap_or(TimeRange::Hour), &rights).await
}

pub async fn update(
    mut server: Server,
    rights: Rights,
    Valid(input): Valid<UpdateServer>,
) -> laravel::Result<Redirect> {
    input.check_group(&rights)?;

    let is_same_machine = input.host.present().is_none_or(|host| *host == server.host)
        && input.port.present().is_none_or(|port| *port == server.port);
    let host_key = server.host_key.clone().filter(|_| is_same_machine);

    update!(server { host_key, ..input }).await?;

    Ok(Redirect::back().with("status", "Réglages enregistrés."))
}

pub async fn destroy(server: Server) -> laravel::Result<Redirect> {
    let name = server.name.clone();
    let advice = if server.connection.is_agent() {
        "La clé de son agent n'ouvre plus rien : désinstalle-le du serveur si ce n'est pas déjà fait."
    } else {
        "Pense à supprimer la clé « driolia-panel » de son fichier authorized_keys."
    };

    let target = Target::Server(server.id);
    server.delete().await?;
    scope_cleaner::forget(target).await?;

    Ok(redirect!(index).with("status", format!("{name} a été retiré du panel. {advice}")))
}
