use laravel::model::{Faker, HasMany, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

use crate::models::Server;

/// Servers that belong together: a project, a client, a role. A server is in one group at most.
#[model]
pub struct ServerGroup {
    pub id: i64,
    pub name: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[has_many]
    pub servers: HasMany<Server>,
}

#[factory(ServerGroup)]
pub struct ServerGroupFactory;

impl ServerGroupFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<ServerGroup> {
        create!(ServerGroup {
            name: fake.unique().word(),
        })
    }
}
