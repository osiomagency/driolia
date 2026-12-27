//! What an alert rule, a scheduled command, a custom metric or a dashboard applies to: every server, or
//! some groups and some servers.

use std::collections::{BTreeSet, HashMap};

use laravel::db::{self, Condition, IntoExpr};
use laravel::validation::{Field, RuleError, ValidationRule};
use serde::{Deserialize, Serialize};

use crate::models::{Server, ServerGroup};
use crate::monitoring::metric_catalog::ChoiceGroup;
use crate::support::rights::Rights;

const GONE: &str = "Ce serveur ou ce groupe n'existe plus.";
const SOME_GONE: &str = "Un de ces serveurs ou de ces groupes n'existe plus.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Target {
    Everything,
    Group(i64),
    Server(i64),
}

impl Target {
    /// Reads "all", "group:3" or "server:7".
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

    fn covers(self, server_id: Option<i64>, server_group_id: Option<i64>) -> bool {
        match self {
            Self::Everything => true,
            Self::Group(id) => server_group_id == Some(id),
            Self::Server(id) => server_id == Some(id),
        }
    }

    fn precision(self) -> u8 {
        match self {
            Self::Everything => 0,
            Self::Group(_) => 1,
            Self::Server(_) => 2,
        }
    }
}

impl From<Target> for String {
    fn from(target: Target) -> Self {
        target.value()
    }
}

impl TryFrom<String> for Target {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        Self::parse(&text).ok_or_else(|| format!("unknown target: {text}"))
    }
}

/// Without any target it covers nothing: a scope that lost its servers must not become "every server".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, db::Json)]
#[serde(transparent)]
pub struct Scope(Vec<Target>);

impl Scope {
    pub fn everything() -> Self {
        Self(vec![Target::Everything])
    }

    pub fn group(id: i64) -> Self {
        Self(vec![Target::Group(id)])
    }

    pub fn server(id: i64) -> Self {
        Self(vec![Target::Server(id)])
    }

    /// Reads what the `ui.scope_picker` component sends: "all", or "group:3,server:7".
    pub fn parse(text: &str) -> Option<Self> {
        let targets: BTreeSet<_> = text
            .split(',')
            .map(|part| Target::parse(part.trim()))
            .collect::<Option<_>>()?;

        Some(if targets.contains(&Target::Everything) {
            Self::everything()
        } else {
            Self(targets.into_iter().collect())
        })
    }

    pub fn value(&self) -> String {
        self.0.iter().map(|target| target.value()).collect::<Vec<_>>().join(",")
    }

    pub fn targets(&self) -> &[Target] {
        &self.0
    }

    pub fn is_everything(&self) -> bool {
        self.0.contains(&Target::Everything)
    }

    pub fn server_ids(&self) -> Vec<i64> {
        self.0
            .iter()
            .filter_map(|target| match target {
                Target::Server(id) => Some(*id),
                _ => None,
            })
            .collect()
    }

    pub fn server_group_ids(&self) -> Vec<i64> {
        self.0
            .iter()
            .filter_map(|target| match target {
                Target::Group(id) => Some(*id),
                _ => None,
            })
            .collect()
    }

    pub fn covers(&self, server_id: Option<i64>, server_group_id: Option<i64>) -> bool {
        self.precision(server_id, server_group_id).is_some()
    }

    /// How narrowly it covers a server, or None when it does not: a rule that names the server wins over one that
    /// names its group, which wins over a general one.
    pub fn precision(&self, server_id: Option<i64>, server_group_id: Option<i64>) -> Option<u8> {
        self.0
            .iter()
            .filter(|target| target.covers(server_id, server_group_id))
            .map(|target| target.precision())
            .max()
    }

    /// None once nothing is left.
    pub fn without(&self, gone: Target) -> Option<Self> {
        let targets: Vec<_> = self.0.iter().copied().filter(|target| *target != gone).collect();

        (!targets.is_empty()).then_some(Self(targets))
    }

    async fn exists(&self) -> laravel::Result<bool> {
        let (servers, groups) = (self.server_ids(), self.server_group_ids());
        let known_servers = Server::query()
            .filter(Server::id.is_in(servers.iter().copied()))
            .count()
            .await?;
        let known_groups = ServerGroup::query()
            .filter(ServerGroup::id.is_in(groups.iter().copied()))
            .count()
            .await?;

        Ok(known_servers as usize == servers.len() && known_groups as usize == groups.len())
    }
}

/// Whether the scope in this column names one of these targets.
pub fn names_any(column: impl IntoExpr, targets: impl IntoIterator<Item = Target>) -> Condition {
    let column = column.into_expr();
    let targets: Vec<_> = targets.into_iter().map(Target::value).collect();

    db::raw!("exists (select 1 from jsonb_array_elements_text({column}) as target where target in ({...targets}))")
        .into()
}

#[derive(db::FromRow)]
struct Named {
    id: i64,
    name: String,
}

/// The groups and the servers that an account sees. Not the models: their keys and their metrics are heavy to read.
async fn named(rights: &Rights) -> laravel::Result<(Vec<Named>, Vec<Named>)> {
    let groups = db::table("server_groups")
        .select(["id", "name"])
        .filter(rights.server_groups())
        .order_by("name")
        .get()
        .await?;
    let servers = db::table("servers")
        .select(["id", "name"])
        .filter(rights.servers())
        .order_by("name")
        .get()
        .await?;

    Ok((groups, servers))
}

/// What is called what, to describe a scope.
pub struct ScopeNames {
    servers: HashMap<i64, String>,
    groups: HashMap<i64, String>,
}

impl ScopeNames {
    /// How many names are given before "et 2 autres".
    const SHOWN: usize = 3;

    /// Only what the account sees: the rest is left out of the descriptions.
    pub async fn load_for(rights: &Rights) -> laravel::Result<Self> {
        let (groups, servers) = named(rights).await?;

        Ok(Self {
            servers: servers.into_iter().map(|server| (server.id, server.name)).collect(),
            groups: groups.into_iter().map(|group| (group.id, group.name)).collect(),
        })
    }

    /// For example "Groupe Production, web-1 et 2 autres".
    pub fn describe(&self, scope: &Scope) -> String {
        if scope.is_everything() {
            return "Tous les serveurs".to_owned();
        }

        let names: Vec<_> = scope
            .targets()
            .iter()
            .filter_map(|target| match target {
                Target::Everything => None,
                Target::Group(id) => self.groups.get(id).map(|name| format!("Groupe {name}")),
                Target::Server(id) => self.servers.get(id).cloned(),
            })
            .collect();

        enumerate(&names, Self::SHOWN).unwrap_or_else(|| "Aucun serveur".to_owned())
    }
}

/// "a", "a et b", "a, b et 3 autres". None without any name.
pub fn enumerate(names: &[String], shown: usize) -> Option<String> {
    let (last, first) = names.split_last()?;

    if first.is_empty() {
        return Some(last.clone());
    }

    if names.len() <= shown {
        return Some(format!("{} et {last}", first.join(", ")));
    }

    let kept = shown.saturating_sub(1).max(1);

    Some(match names.len() - kept {
        1 => format!("{} et 1 autre", names[..kept].join(", ")),
        others => format!("{} et {others} autres", names[..kept].join(", ")),
    })
}

/// The groups and the servers to choose from, besides "all".
pub async fn choices(rights: &Rights) -> laravel::Result<Vec<ChoiceGroup>> {
    let (groups, servers) = named(rights).await?;

    Ok([
        ChoiceGroup {
            label: "Groupes".to_owned(),
            options: groups
                .into_iter()
                .map(|group| (Target::Group(group.id).value(), group.name))
                .collect(),
        },
        ChoiceGroup {
            label: "Serveurs".to_owned(),
            options: servers
                .into_iter()
                .map(|server| (Target::Server(server.id).value(), server.name))
                .collect(),
        },
    ]
    .into_iter()
    .filter(|choice| !choice.options.is_empty())
    .collect())
}

/// Whether everything it names can be chosen by this account. "All" can: only its own servers are ever shown.
pub async fn is_offered(scope: &Scope, rights: &Rights) -> laravel::Result<bool> {
    let choices = choices(rights).await?;
    let offered: BTreeSet<_> = choices
        .iter()
        .flat_map(|choice| choice.options.iter().map(|(value, _)| value.as_str()))
        .collect();

    Ok(scope
        .targets()
        .iter()
        .all(|target| *target == Target::Everything || offered.contains(target.value().as_str())))
}

pub fn gone(scope: &Scope) -> &'static str {
    if scope.targets().len() > 1 { SOME_GONE } else { GONE }
}

/// Why a role limited to some groups cannot choose this. It does not say whether a server it does not see exists.
pub fn out_of_reach(scope: &Scope) -> &'static str {
    if scope.is_everything() {
        "Choisis un des groupes ou des serveurs de ton rôle."
    } else {
        gone(scope)
    }
}

/// A validation rule: the groups and the servers still exist.
pub struct KnownScope;

impl ValidationRule for KnownScope {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let scope = field.value.and_then(|value| value.as_str()).and_then(Scope::parse);

        match scope {
            None => Err(field.reject(GONE)),
            Some(scope) if scope.exists().await? => Ok(()),
            Some(scope) => Err(field.reject(gone(&scope))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_is_read_and_written_the_same_way() {
        let scope = Scope::parse("server:7, group:3,server:7").unwrap();

        assert_eq!(scope.value(), "group:3,server:7");
        assert_eq!(Scope::parse("server:7,all"), Some(Scope::everything()));

        for text in ["", "partout", "server:7,", "server:x"] {
            assert_eq!(Scope::parse(text), None, "{text}");
        }
    }

    #[test]
    fn the_narrowest_target_counts() {
        let scope = Scope::parse("group:3,server:7").unwrap();

        assert_eq!(scope.precision(Some(7), Some(3)), Some(2));
        assert_eq!(scope.precision(Some(8), Some(3)), Some(1));
        assert_eq!(scope.precision(Some(8), None), None);
        assert_eq!(Scope::everything().precision(None, None), Some(0));
    }

    #[test]
    fn a_scope_that_lost_everything_is_none() {
        let scope = Scope::parse("group:3,server:7").unwrap();
        let rest = scope.without(Target::Group(3)).unwrap();

        assert_eq!(rest, Scope::server(7));
        assert_eq!(rest.without(Target::Server(7)), None);
    }

    #[test]
    fn long_lists_are_cut() {
        let names = |count: usize| (1..=count).map(|number| format!("web-{number}")).collect::<Vec<_>>();

        assert_eq!(enumerate(&names(0), 3), None);
        assert_eq!(enumerate(&names(1), 3).unwrap(), "web-1");
        assert_eq!(enumerate(&names(3), 3).unwrap(), "web-1, web-2 et web-3");
        assert_eq!(enumerate(&names(5), 3).unwrap(), "web-1, web-2 et 3 autres");
    }
}
