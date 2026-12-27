//! What an account may do, and on which servers. Everything that depends on it asks here: the
//! middleware that opens the routes, the lists, the forms and the views.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use laravel::auth::Auth;
use laravel::axum::extract::FromRequestParts;
use laravel::axum::http::request::Parts;
use laravel::db::{self, Condition, IntoExpr, col};
use laravel::prelude::*;

use crate::models::{
    AlertRule, CommandLog, CustomMetric, Monitor, Permission, Problem, Role, ScheduledCommand, Server, ServerGroup,
    User,
};
use crate::services::command_guard::CommandLimits;
use crate::support::scope::{Scope, Target};

/// Leaves nobody out: every row matches `is_not_in` of an empty list.
const NO_IDS: [i64; 0] = [];

/// In a handler, `rights: Rights` gives those of the account that calls it.
#[derive(Clone, Debug)]
pub struct Rights {
    pub role_name: String,
    is_admin: bool,
    permissions: Vec<Permission>,
    refused_commands: Vec<String>,
    /// The only groups it sees, or None when it sees every server, even those without a group.
    group_ids: Option<BTreeSet<i64>>,
}

/// Read once per request.
#[laravel::once]
async fn rights_of(role_id: i64) -> laravel::Result<Arc<Rights>> {
    Rights::read(role_id).await.map(Arc::new)
}

impl<S: Send + Sync> FromRequestParts<S> for Rights {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> laravel::Result<Self> {
        let auth = Auth::<User>::from_request_parts(parts, state).await?;
        let user = auth.user().await?.or_abort(401)?;

        Self::of(&user).await
    }
}

impl Rights {
    pub async fn of(user: &User) -> laravel::Result<Self> {
        rights_of(user.role_id).await.map(Arc::unwrap_or_clone)
    }

    /// Straight from the database, for the decisions that must not rely on what the request has already read.
    pub async fn read(role_id: i64) -> laravel::Result<Self> {
        let role = Role::query()
            .with(Role::server_groups)
            .filter(Role::id.eq(role_id))
            .sole()
            .await?;

        Ok(Self::from_role(&role))
    }

    /// Those of the account as it is now, not as it was when the request started.
    pub async fn now(user: &User) -> laravel::Result<Self> {
        let user = User::find(user.id).await?.or_abort(403)?;

        Self::read(user.role_id).await
    }

    /// The `server_groups` relationship must be loaded.
    pub fn from_role(role: &Role) -> Self {
        let is_limited = role.is_limited && !role.is_built_in();

        Self {
            role_name: role.name.clone(),
            is_admin: role.id == Role::ADMIN,
            permissions: role.effective_permissions(),
            refused_commands: role.refused_commands(),
            group_ids: is_limited.then(|| role.server_groups.iter().map(|group| group.id).collect()),
        }
    }

    pub fn is_admin(&self) -> bool {
        self.is_admin
    }

    pub fn can(&self, permission: Permission) -> bool {
        self.permissions.contains(&permission)
    }

    pub fn can_any(&self, permissions: &[Permission]) -> bool {
        permissions.iter().any(|permission| self.can(*permission))
    }

    /// Why the role is refused what asks for one of these permissions, or None when it is not.
    pub fn refusal(&self, permissions: &[Permission]) -> Option<String> {
        if permissions.is_empty() || self.can_any(permissions) {
            return None;
        }

        let names: Vec<_> = permissions
            .iter()
            .map(|permission| format!("« {} »", permission.label()))
            .collect();

        Some(format!(
            "Il manque une permission à ton rôle : {}. Demande à un administrateur.",
            names.join(" ou ")
        ))
    }

    /// How the commands that this account writes are run.
    pub fn command_limits(&self) -> CommandLimits {
        CommandLimits {
            is_limited: !self.can(Permission::RunAsRoot),
            blocked: self.refused_commands.clone(),
        }
    }

    pub fn refused_commands(&self) -> &[String] {
        &self.refused_commands
    }

    pub fn refuses_command(&self, pattern: &str) -> bool {
        self.refused_commands.iter().any(|refused| refused == pattern)
    }

    /// Whether it only sees the servers of some groups.
    pub fn is_limited(&self) -> bool {
        self.group_ids.is_some()
    }

    pub fn permissions(&self) -> &[Permission] {
        &self.permissions
    }

    /// The only groups it sees, or None when it sees them all.
    pub fn group_ids(&self) -> Option<&BTreeSet<i64>> {
        self.group_ids.as_ref()
    }

    /// Every permission by name, for the views: `can.run_commands`.
    pub fn map(&self) -> BTreeMap<&'static str, bool> {
        Permission::all()
            .map(|permission| (permission.as_str(), self.can(permission)))
            .collect()
    }

    /// Whether the other rights hold nothing that is missing here. Only then may this account give them
    /// to somebody, take them away, or act on an account that has them.
    pub fn include(&self, other: &Self) -> bool {
        let covers_groups = match (&self.group_ids, &other.group_ids) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(groups), Some(others)) => others.is_subset(groups),
        };

        let writes_commands = other.can_any(&[
            Permission::RunCommands,
            Permission::ScheduleCommands,
            Permission::ManageCustomMetrics,
        ]);
        let covers_commands = !writes_commands
            || self
                .refused_commands
                .iter()
                .all(|pattern| other.refuses_command(pattern));

        // An administrator also holds the permissions that do not exist yet.
        self.is_admin
            || (!other.is_admin
                && covers_groups
                && covers_commands
                && other.permissions.iter().all(|permission| self.can(*permission)))
    }

    /// Whether what is in this group, or in none, is within reach.
    pub fn reaches_group(&self, server_group_id: Option<i64>) -> bool {
        match &self.group_ids {
            None => true,
            Some(groups) => server_group_id.is_some_and(|id| groups.contains(&id)),
        }
    }

    pub async fn reaches_server(&self, server_id: Option<i64>) -> laravel::Result<bool> {
        match server_id {
            _ if !self.is_limited() => Ok(true),
            None => Ok(false),
            Some(id) => {
                Server::query()
                    .filter(Server::id.eq(id))
                    .filter(self.servers())
                    .exists()
                    .await
            }
        }
    }

    /// Whether all that it names is within reach.
    pub async fn reaches(&self, scope: &Scope) -> laravel::Result<bool> {
        if !self.is_limited() {
            return Ok(true);
        }

        let groups = scope.server_group_ids();

        if scope.is_everything() || !groups.into_iter().all(|id| self.reaches_group(Some(id))) {
            return Ok(false);
        }

        let servers = scope.server_ids();
        let reached = Server::query()
            .filter(Server::id.is_in(servers.iter().copied()))
            .filter(self.servers())
            .count()
            .await?;

        Ok(reached as usize == servers.len())
    }

    /// `Server::query().filter(rights.servers())`
    pub fn servers(&self) -> Condition {
        match &self.group_ids {
            None => Server::id.is_not_in(NO_IDS),
            Some(groups) => Server::server_group_id.is_in(groups.iter().copied()),
        }
    }

    pub fn server_groups(&self) -> Condition {
        match &self.group_ids {
            None => ServerGroup::id.is_not_in(NO_IDS),
            Some(groups) => ServerGroup::id.is_in(groups.iter().copied()),
        }
    }

    /// Those that watch one of its servers. The others belong to the whole panel.
    pub fn monitors(&self) -> Condition {
        match self.server_ids() {
            None => Monitor::id.is_not_in(NO_IDS),
            Some(servers) => Monitor::server_id.is_in(servers),
        }
    }

    pub fn problems(&self) -> Condition {
        match (self.server_ids(), self.server_ids()) {
            (Some(servers), Some(watched)) => {
                let monitors = db::table("monitors")
                    .select(["id"])
                    .filter(col("server_id").is_in(watched));

                Problem::server_id.is_in(servers) | Problem::monitor_id.is_in(monitors)
            }
            _ => Problem::id.is_not_in(NO_IDS),
        }
    }

    pub fn command_logs(&self) -> Condition {
        match self.server_ids() {
            None => CommandLog::id.is_not_in(NO_IDS),
            Some(servers) => CommandLog::server_id.is_in(servers),
        }
    }

    /// Those that only concern its servers or its groups, not the ones for every server.
    pub fn alert_rules(&self) -> Condition {
        self.scopes_within(AlertRule::scope)
            .unwrap_or_else(|| AlertRule::id.is_not_in(NO_IDS))
    }

    pub fn scheduled_commands(&self) -> Condition {
        self.scopes_within(ScheduledCommand::scope)
            .unwrap_or_else(|| ScheduledCommand::id.is_not_in(NO_IDS))
    }

    /// Those that only run on its servers.
    pub fn custom_metrics(&self) -> Condition {
        self.scopes_within(CustomMetric::scope)
            .unwrap_or_else(|| CustomMetric::id.is_not_in(NO_IDS))
    }

    /// Those with a value on its servers, the ones that run everywhere included.
    pub fn recorded_custom_metrics(&self) -> Condition {
        let Some((groups, servers)) = self.group_targets().zip(self.server_targets()) else {
            return CustomMetric::id.is_not_in(NO_IDS);
        };
        let column = CustomMetric::scope.into_expr();

        db::raw!(
            "exists (select 1 from jsonb_array_elements_text({column}) as target \
             where target = 'all' or target in ({...groups}) or target in ({servers}))"
        )
        .into()
    }

    /// The scopes that name nothing else than its groups and its servers, or None when it sees every server.
    fn scopes_within(&self, column: impl IntoExpr) -> Option<Condition> {
        let (groups, servers) = self.group_targets().zip(self.server_targets())?;
        let column = column.into_expr();

        Some(
            db::raw!(
                "(jsonb_array_length({column}) > 0 and not exists (select 1 \
                 from jsonb_array_elements_text({column}) as target \
                 where target not in ({...groups}) and target not in ({servers})))"
            )
            .into(),
        )
    }

    /// Its groups as a scope names them.
    fn group_targets(&self) -> Option<Vec<String>> {
        let groups = self.group_ids.as_ref()?;

        // A list must not be empty in SQL: no group has the id 0.
        Some([0].iter().chain(groups).map(|id| Target::Group(*id).value()).collect())
    }

    /// Its servers as a scope names them.
    fn server_targets(&self) -> Option<db::Builder> {
        let groups = self.group_ids.as_ref()?;

        Some(
            db::table("servers")
                .select([db::raw!("'server:' || id")])
                .filter(col("server_group_id").is_in(groups.iter().copied())),
        )
    }

    fn server_ids(&self) -> Option<db::Builder> {
        let groups = self.group_ids.as_ref()?;

        Some(
            db::table("servers")
                .select(["id"])
                .filter(col("server_group_id").is_in(groups.iter().copied())),
        )
    }
}
