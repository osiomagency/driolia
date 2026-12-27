use laravel::model::{BelongsTo, Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;

use crate::models::{ScheduledCommand, Server, User};

#[model]
pub struct CommandLog {
    pub id: i64,
    pub server_id: i64,
    pub user_id: Option<i64>,
    /// Set when the panel ran it by itself.
    pub scheduled_command_id: Option<i64>,
    pub command: String,
    pub exit_code: Option<i64>,
    #[default]
    pub timed_out: bool,
    pub duration_ms: Option<i64>,
    pub output: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub server: BelongsTo<Server>,
    #[belongs_to]
    pub user: BelongsTo<Option<User>>,
    #[belongs_to]
    pub scheduled_command: BelongsTo<Option<ScheduledCommand>>,
}

impl CommandLog {
    /// The longest output, in characters, kept for one command.
    pub const MAX_OUTPUT_LENGTH: usize = 60_000;

    /// Stands for the command of an interactive session, of which nothing else is kept.
    pub const TERMINAL_SESSION: &str = "Session de terminal";

    /// Whether it has not ended yet: the end always leaves an output, even an empty one.
    pub fn is_running(&self) -> bool {
        self.output.is_none()
    }

    pub fn succeeded(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }
}

#[factory(CommandLog)]
pub struct CommandLogFactory;

impl CommandLogFactory {
    fn definition(_fake: &mut Faker) -> impl IntoCreate<CommandLog> {
        create!(CommandLog {
            server: Server::factory(),
            user: User::factory(),
            command: "uptime",
            exit_code: 0,
            duration_ms: 120,
            output: " 10:00:00 up 1 day",
        })
    }
}
