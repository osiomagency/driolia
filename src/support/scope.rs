//! What an alert rule or a scheduled command applies to: every server, a group, or a single server.

use laravel::validation::{Field, RuleError, ValidationRule};

use crate::models::{Server, ServerGroup};
use crate::monitoring::metric_catalog::ChoiceGroup;
use crate::support::rights::Rights;

const GONE: &str = "Ce serveur ou ce groupe n'existe plus.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Everything,
    Group(i64),
    Server(i64),
}

impl Scope {
    pub fn new(server_id: Option<i64>, server_group_id: Option<i64>) -> Self {
        match (server_id, server_group_id) {
            (Some(id), _) => Self::Server(id),
            (None, Some(id)) => Self::Group(id),
            (None, None) => Self::Everything,
        }
    }

    /// Reads the value of the select: "all", "group:3" or "server:7".
    pub fn parse(text: &str) -> Option<Self> {
        match text.split_once(':') {
            Some(("group", id)) => id.parse().ok().map(Self::Group),
            Some(("server", id)) => id.parse().ok().map(Self::Server),
            _ => (text == "all").then_some(Self::Everything),
        }
    }

    pub fn value(self) -> String {
        match self {
            Self::Everything => "all".to_owned(),
            Self::Group(id) => format!("group:{id}"),
            Self::Server(id) => format!("server:{id}"),
        }
    }

    pub fn server_id(self) -> Option<i64> {
        match self {
            Self::Server(id) => Some(id),
            _ => None,
        }
    }

    pub fn server_group_id(self) -> Option<i64> {
        match self {
            Self::Group(id) => Some(id),
            _ => None,
        }
    }

    pub fn covers(self, server_id: Option<i64>, server_group_id: Option<i64>) -> bool {
        match self {
            Self::Everything => true,
            Self::Group(id) => server_group_id == Some(id),
            Self::Server(id) => server_id == Some(id),
        }
    }

    /// How narrow it is: a rule for one server wins over one for its group, which wins over a general one.
    pub fn precision(self) -> u8 {
        match self {
            Self::Everything => 0,
            Self::Group(_) => 1,
            Self::Server(_) => 2,
        }
    }

    async fn exists(self) -> laravel::Result<bool> {
        match self {
            Self::Everything => Ok(true),
            Self::Group(id) => Ok(ServerGroup::find(id).await?.is_some()),
            Self::Server(id) => Ok(Server::find(id).await?.is_some()),
        }
    }
}

/// The groups and the servers to choose from, besides "all".
pub async fn choices(rights: &Rights) -> laravel::Result<Vec<ChoiceGroup>> {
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

    Ok([
        ChoiceGroup {
            label: "Un groupe".to_owned(),
            options: groups
                .into_iter()
                .map(|group| (Scope::Group(group.id).value(), group.name))
                .collect(),
        },
        ChoiceGroup {
            label: "Un seul serveur".to_owned(),
            options: servers
                .into_iter()
                .map(|server| (Scope::Server(server.id).value(), server.name))
                .collect(),
        },
    ]
    .into_iter()
    .filter(|choice| !choice.options.is_empty())
    .collect())
}

/// Why a role limited to some groups cannot choose this. It does not say whether a server it does not see exists.
pub fn out_of_reach(scope: Scope) -> &'static str {
    match scope {
        Scope::Everything => "Choisis un des groupes ou des serveurs de ton rôle.",
        _ => GONE,
    }
}

/// A validation rule: the group or the server still exists.
pub struct KnownScope;

impl ValidationRule for KnownScope {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let scope = field.value.and_then(|value| value.as_str()).and_then(Scope::parse);

        match scope {
            Some(scope) if scope.exists().await? => Ok(()),
            _ => Err(field.reject(GONE)),
        }
    }
}
