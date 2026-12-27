use laravel::db::{Condition, Json};
use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

use crate::models::Server;
use crate::services::command_guard::CommandLimits;
use crate::support::scope::{Scope, Target, names_any};
use crate::support::units::Unit;

/// A command that prints a number, run every minute on every server or on some of them.
#[model]
pub struct CustomMetric {
    pub id: i64,
    #[default]
    pub scope: Scope,
    pub name: String,
    pub command: String,
    /// Whether it runs without the rights to change the server, see `limited_shell`.
    #[default]
    pub is_limited: bool,
    /// The patterns refused to whoever wrote it last, at that time.
    #[default]
    pub blocked_commands: Json<Vec<String>>,
    pub unit: Unit,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl CustomMetric {
    pub fn limits(&self) -> CommandLimits {
        CommandLimits {
            is_limited: self.is_limited,
            blocked: self.blocked_commands.to_vec(),
        }
    }

    pub fn metric_key(&self) -> String {
        format!("custom.value[{}]", self.id)
    }

    /// The metrics to read on this server.
    pub fn applies_to(server: &Server) -> Condition {
        let targets = [Target::Everything, Target::Server(server.id)];

        names_any(
            CustomMetric::scope,
            targets.into_iter().chain(server.server_group_id.map(Target::Group)),
        )
    }
}

#[factory(CustomMetric)]
pub struct CustomMetricFactory;

impl CustomMetricFactory {
    fn definition(_fake: &mut Faker) -> impl IntoCreate<CustomMetric> {
        create!(CustomMetric {
            name: "Tâches en attente",
            command: "redis-cli llen queues:default",
            unit: Unit::Count,
        })
    }
}
