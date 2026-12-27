use laravel::auth::Auth;
use laravel::db;
use laravel::http::{Next, middleware};
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::view;
use serde::Serialize;

use crate::models::{PanelUpdates, Problem, ServerGroup, ServerStatus, User};
use crate::services::panel_updates;
use crate::support::collector;
use crate::support::rights::Rights;

#[derive(db::FromRow, Serialize)]
struct NavigationServer {
    id: i64,
    name: String,
    status: ServerStatus,
    server_group_id: Option<i64>,
    #[serde(skip)]
    last_seen_at: Option<Timestamp>,
}

/// Gives every page what the layout shows around it: the person, the servers and the open problems.
#[middleware]
pub async fn share_layout(auth: Auth<User>, rights: Rights, request: Request, next: Next) -> laravel::Result<Response> {
    // Not the models: their metrics and inventories are too heavy to be read on every page.
    let servers: Vec<NavigationServer> = db::table("servers")
        .select(["id", "name", "status", "server_group_id", "last_seen_at"])
        .filter(rights.servers())
        .order_by("name")
        .order_by("id")
        .get()
        .await?;
    let has_been_collected = servers.iter().any(|server| server.last_seen_at.is_some());

    view::share("current_path", request.path());
    view::share("current_user", auth.user().await?);
    view::share("can", rights.map());
    view::share("is_admin", rights.is_admin());
    view::share("sees_every_server", !rights.is_limited());
    view::share(
        "open_problem_count",
        Problem::query()
            .filter(Problem::is_open())
            .filter(rights.problems())
            .count()
            .await?,
    );
    view::share(
        "collector_is_stopped",
        has_been_collected && !collector::is_running().await?,
    );
    // Only on the home page: a version can wait, and the other pages do not have to say so.
    if rights.is_admin() && request.path() == "/" {
        let updates = PanelUpdates::current().await?;
        view::share(
            "announced_version",
            updates.as_ref().and_then(panel_updates::newer_version),
        );
    }

    view::share("navigation_servers", servers);
    view::share("server_groups", server_groups(&rights).await?);

    Ok(next.run(request).await)
}

/// The id and the name of each group, then what holds the servers left out of them.
async fn server_groups(rights: &Rights) -> laravel::Result<Vec<(Option<i64>, String)>> {
    let groups = ServerGroup::query()
        .filter(rights.server_groups())
        .order_by(ServerGroup::name)
        .get()
        .await?;

    Ok(groups
        .into_iter()
        .map(|group| (Some(group.id), group.name))
        .chain([(None, "Sans groupe".to_owned())])
        .collect())
}
