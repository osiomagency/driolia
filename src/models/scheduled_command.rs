use laravel::db::Json;
use laravel::model::{BelongsTo, Faker, IntoCreate, create, factory, model};
use laravel::prelude::*;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::config::panel::Panel;
use crate::models::{Server, ServerGroup};
use crate::services::command_guard::CommandLimits;
use crate::support::scope::Scope;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Frequency {
    Hourly,
    Daily,
    Weekly,
    Monthly,
}

impl Frequency {
    pub const ALL: [Self; 4] = [Self::Hourly, Self::Daily, Self::Weekly, Self::Monthly];

    pub fn label(self) -> &'static str {
        match self {
            Self::Hourly => "Toutes les heures",
            Self::Daily => "Tous les jours",
            Self::Weekly => "Toutes les semaines",
            Self::Monthly => "Tous les mois",
        }
    }
}

/// Monday is 1, Sunday is 7.
pub const WEEKDAYS: [(i64, &str); 7] = [
    (1, "lundi"),
    (2, "mardi"),
    (3, "mercredi"),
    (4, "jeudi"),
    (5, "vendredi"),
    (6, "samedi"),
    (7, "dimanche"),
];

/// A command the panel runs by itself, at a regular time, on a server, a group or every server.
#[model]
pub struct ScheduledCommand {
    pub id: i64,
    pub name: String,
    pub command: String,
    pub server_id: Option<i64>,
    pub server_group_id: Option<i64>,
    pub user_id: Option<i64>,
    /// Whether it runs without the rights to change the server, see `limited_shell`.
    #[default]
    pub is_limited: bool,
    /// The patterns refused to whoever wrote it last, at that time.
    #[default]
    pub blocked_commands: Json<Vec<String>>,
    pub frequency: Frequency,
    /// "HH:MM", in the timezone of the panel. Only the minutes count when it runs every hour.
    pub time: String,
    #[default]
    pub weekday: i64,
    /// 28 at most, so that every month has it.
    #[default]
    pub month_day: i64,
    #[default]
    pub is_enabled: bool,
    pub next_run_at: Option<Timestamp>,
    pub last_run_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub server: BelongsTo<Option<Server>>,
    #[belongs_to]
    pub server_group: BelongsTo<Option<ServerGroup>>,
}

impl ScheduledCommand {
    pub fn limits(&self) -> CommandLimits {
        CommandLimits {
            is_limited: self.is_limited,
            blocked: self.blocked_commands.to_vec(),
        }
    }

    pub fn scope(&self) -> Scope {
        Scope::new(self.server_id, self.server_group_id)
    }

    pub fn schedule(&self) -> Schedule<'_> {
        Schedule {
            frequency: self.frequency,
            time: &self.time,
            weekday: self.weekday,
            month_day: self.month_day,
        }
    }

    /// The servers it runs on: those that were connected at least once and accept commands.
    pub async fn targets(&self) -> laravel::Result<Vec<Server>> {
        let scope = self.scope();
        let mut servers = Server::query()
            .filter(Server::last_seen_at.is_not_null())
            .order_by(Server::name)
            .get()
            .await?;
        servers.retain(|server| {
            server.connection.accepts_commands() && scope.covers(Some(server.id), server.server_group_id)
        });

        Ok(servers)
    }
}

/// When a command runs.
#[derive(Clone, Copy, Debug)]
pub struct Schedule<'a> {
    pub frequency: Frequency,
    pub time: &'a str,
    pub weekday: i64,
    pub month_day: i64,
}

impl Schedule<'_> {
    /// The first time it is due after this moment.
    pub fn next_after(&self, moment: Timestamp) -> laravel::Result<Timestamp> {
        let config = laravel::config();
        let timezone = &config.section::<Panel>().timezone;
        let (timezone, local) = match moment.in_tz(timezone) {
            Ok(local) => (timezone.as_str(), local),
            Err(_) => ("UTC", moment.in_tz("UTC")?),
        };
        let (hour, minute) = parse_time(self.time).unwrap_or_default();

        if self.frequency == Frequency::Hourly {
            let this_hour = local.with().minute(minute).second(0).subsec_nanosecond(0).build()?;
            let due = if this_hour > local {
                this_hour
            } else {
                this_hour.checked_add(1.hour())?
            };

            return Ok(due.timestamp());
        }

        // A month and a day hold every possible case.
        for days in 0..=32_i64 {
            let date = local.date().checked_add(days.days())?;
            let is_due = match self.frequency {
                Frequency::Hourly | Frequency::Daily => true,
                Frequency::Weekly => i64::from(date.weekday().to_monday_one_offset()) == self.weekday,
                Frequency::Monthly => i64::from(date.day()) == self.month_day,
            };
            let due = date.at(hour, minute, 0, 0).in_tz(timezone)?;

            if is_due && due > local {
                return Ok(due.timestamp());
            }
        }

        Err(laravel::Error::msg("a schedule without a next time"))
    }

    /// For example "Toutes les semaines, le lundi à 03:00".
    pub fn describe(&self) -> String {
        let frequency = self.frequency.label();

        match self.frequency {
            Frequency::Hourly => {
                let minute = parse_time(self.time).unwrap_or_default().1;

                format!("{frequency}, à la minute {minute:02}")
            }
            Frequency::Daily => format!("{frequency} à {}", self.time),
            Frequency::Weekly => {
                let day = WEEKDAYS
                    .into_iter()
                    .find(|(number, _)| *number == self.weekday)
                    .map_or("lundi", |(_, name)| name);

                format!("{frequency}, le {day} à {}", self.time)
            }
            Frequency::Monthly => format!("{frequency}, le {} à {}", self.month_day, self.time),
        }
    }
}

/// The hour and the minute of "HH:MM".
pub fn parse_time(text: &str) -> Option<(i8, i8)> {
    let (hour, minute) = text.split_once(':')?;
    let is_number = |part: &str| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_digit());

    if !is_number(hour) || !is_number(minute) {
        return None;
    }

    let (hour, minute) = (hour.parse().ok()?, minute.parse().ok()?);

    (hour < 24 && minute < 60).then_some((hour, minute))
}

#[factory(ScheduledCommand)]
pub struct ScheduledCommandFactory;

impl ScheduledCommandFactory {
    /// Every night at three, on every server.
    fn definition(_fake: &mut Faker) -> impl IntoCreate<ScheduledCommand> {
        create!(ScheduledCommand {
            name: "Nettoyage",
            command: "docker system prune -f",
            frequency: Frequency::Daily,
            time: "03:00",
            next_run_at: laravel::now().timestamp() + 1.hour(),
        })
    }

    pub fn due(self) -> Self {
        self.state(|command, _| command.next_run_at(laravel::now().timestamp() - 10.seconds()))
    }
}
