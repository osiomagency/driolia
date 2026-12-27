use laravel::db::Condition;
use laravel::model::{BelongsTo, Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

use crate::models::Server;
use crate::support::units::Unit;

/// A command that prints a number, run every minute on one server or on all of them.
#[model]
pub struct CustomMetric {
    pub id: i64,
    pub server_id: Option<i64>,
    pub name: String,
    pub command: String,
    pub unit: Unit,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub server: BelongsTo<Option<Server>>,
}

impl CustomMetric {
    pub fn metric_key(&self) -> String {
        format!("custom.value[{}]", self.id)
    }

    /// The metrics to read on this server.
    pub fn applies_to(server_id: i64) -> Condition {
        CustomMetric::server_id.is_null() | CustomMetric::server_id.eq(server_id)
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
