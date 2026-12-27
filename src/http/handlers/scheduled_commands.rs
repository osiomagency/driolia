use laravel::model::{create, update};
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::{Field, RuleError, ValidationRule, invalid};
use laravel::view::View;
use serde::Serialize;

use crate::models::{CommandLog, Frequency, ScheduledCommand, Server, User, WEEKDAYS, parse_time};
use crate::support::rights::Rights;
use crate::support::scope::{self, KnownScope, Scope};

const MAX_LOGS: u64 = 20;

struct TimeOfDay;

impl ValidationRule for TimeOfDay {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        match field.value.and_then(|value| value.as_str()).and_then(parse_time) {
            Some(_) => Ok(()),
            None => Err(field.reject("Indique une heure, par exemple 03:00.")),
        }
    }
}

#[laravel::input(fills = ScheduledCommand)]
#[validate(authenticated)]
pub struct ScheduledCommandForm {
    #[validate(
        required.message("Donne un nom à cette commande."),
        max_length(80).message("Le nom ne peut pas dépasser 80 caractères."),
    )]
    name: String,
    #[validate(
        required.message("Indique la commande à exécuter."),
        max_length(4000).message("La commande ne peut pas dépasser 4000 caractères."),
    )]
    command: String,
    #[fill(skip)]
    #[validate(required.message("Choisis où lancer la commande."), KnownScope)]
    scope: String,
    #[validate(required.message("Choisis une fréquence."), invalid = "Choisis une fréquence.")]
    frequency: Frequency,
    #[validate(required.message("Indique une heure, par exemple 03:00."), TimeOfDay)]
    time: String,
    #[validate(
        required.message("Choisis un jour."),
        between(1, 7).message("Choisis un jour."),
        invalid = "Choisis un jour.",
    )]
    weekday: i64,
    #[validate(
        required.message("Le jour doit être compris entre 1 et 28."),
        between(1, 28).message("Le jour doit être compris entre 1 et 28."),
        invalid = "Le jour doit être compris entre 1 et 28.",
    )]
    month_day: i64,
    #[serde(default)]
    is_enabled: bool,
}

#[derive(Serialize)]
struct Row {
    id: i64,
    name: String,
    command: String,
    schedule: String,
    scope_name: String,
    is_enabled: bool,
    next_run_at: Option<Timestamp>,
    last_run_at: Option<Timestamp>,
    /// Of the last run: how many servers answered it, and how many of them failed.
    run_count: usize,
    failure_count: usize,
}

#[derive(Serialize)]
struct Fields {
    id: Option<i64>,
    name: Option<String>,
    command: Option<String>,
    scope: String,
    frequency: Frequency,
    time: String,
    weekday: i64,
    month_day: i64,
    is_enabled: bool,
}

#[derive(Serialize)]
struct Outcome {
    is_running: bool,
    server_name: String,
    exit_code: Option<i64>,
    timed_out: bool,
    created_at: Timestamp,
    output: Option<String>,
}

pub async fn index(rights: Rights) -> laravel::Result<View> {
    let commands = ScheduledCommand::query()
        .with((ScheduledCommand::server, ScheduledCommand::server_group))
        .filter(rights.scheduled_commands())
        .order_by(ScheduledCommand::name)
        .get()
        .await?;
    let mut rows = Vec::with_capacity(commands.len());

    for command in commands {
        let logs = match command.last_run_at {
            Some(last_run_at) => {
                CommandLog::query()
                    .filter(CommandLog::scheduled_command_id.eq(command.id))
                    .filter(rights.command_logs())
                    .filter(CommandLog::created_at.ge(last_run_at))
                    .get()
                    .await?
            }
            None => Vec::new(),
        };
        let scope_name = match command.scope() {
            Scope::Everything => "Tous les serveurs".to_owned(),
            Scope::Group(_) => command
                .server_group
                .as_ref()
                .map(|group| format!("Groupe {}", group.name))
                .unwrap_or_default(),
            Scope::Server(_) => command
                .server
                .as_ref()
                .map(|server| server.name.clone())
                .unwrap_or_default(),
        };

        rows.push(Row {
            id: command.id,
            schedule: command.schedule().describe(),
            scope_name,
            is_enabled: command.is_enabled,
            next_run_at: command.next_run_at,
            last_run_at: command.last_run_at,
            run_count: logs.len(),
            failure_count: logs.iter().filter(|log| !log.succeeded()).count(),
            name: command.name,
            command: command.command,
        });
    }

    Ok(view("scheduled-commands.index", data! { commands => rows }))
}

pub async fn create(rights: Rights) -> laravel::Result<View> {
    let fields = Fields {
        id: None,
        name: None,
        command: None,
        scope: String::new(),
        frequency: Frequency::Daily,
        time: "03:00".to_owned(),
        weekday: 1,
        month_day: 1,
        is_enabled: true,
    };

    form(fields, Vec::new(), &rights).await
}

pub async fn store(
    Authenticated(user): Authenticated<User>,
    rights: Rights,
    Valid(input): Valid<ScheduledCommandForm>,
) -> laravel::Result<Redirect> {
    let scope = scope_of(&input, &rights).await?;
    let next_run_at = next_run_of(&input)?;
    let limits = rights.command_limits();
    let command = create!(ScheduledCommand {
        server_id: scope.server_id(),
        server_group_id: scope.server_group_id(),
        user_id: user.id,
        is_limited: limits.is_limited,
        blocked_commands: limits.blocked,
        next_run_at,
        ..input
    })
    .await?;

    Ok(redirect!(index).with("status", format!("Commande « {} » programmée.", command.name)))
}

pub async fn edit(command: ScheduledCommand, rights: Rights) -> laravel::Result<View> {
    let logs = CommandLog::query()
        .with(CommandLog::server)
        .filter(CommandLog::scheduled_command_id.eq(command.id))
        .filter(rights.command_logs())
        .order_by(CommandLog::id.desc())
        .limit(MAX_LOGS)
        .get()
        .await?
        .into_iter()
        .map(|log| Outcome {
            is_running: log.is_running(),
            server_name: log.server.name.clone(),
            exit_code: log.exit_code,
            timed_out: log.timed_out,
            created_at: log.created_at,
            output: log.output.filter(|output| !output.trim().is_empty()),
        })
        .collect();
    let fields = Fields {
        id: Some(command.id),
        scope: command.scope().value(),
        name: Some(command.name),
        command: Some(command.command),
        frequency: command.frequency,
        time: command.time,
        weekday: command.weekday,
        month_day: command.month_day,
        is_enabled: command.is_enabled,
    };

    form(fields, logs, &rights).await
}

pub async fn update(
    Authenticated(user): Authenticated<User>,
    mut command: ScheduledCommand,
    rights: Rights,
    Valid(input): Valid<ScheduledCommandForm>,
) -> laravel::Result<Redirect> {
    let scope = scope_of(&input, &rights).await?;
    let next_run_at = next_run_of(&input)?;

    // Runs are recorded under the name of whoever last decided what they do, and have the rights of that account.
    let limits = rights.command_limits();
    update!(command {
        server_id: scope.server_id(),
        server_group_id: scope.server_group_id(),
        user_id: user.id,
        is_limited: limits.is_limited,
        blocked_commands: limits.blocked,
        next_run_at,
        ..input
    })
    .await?;

    Ok(redirect!(index).with("status", format!("Commande « {} » enregistrée.", command.name)))
}

pub async fn destroy(command: ScheduledCommand) -> laravel::Result<Redirect> {
    let status = format!("Commande « {} » supprimée.", command.name);

    command.delete().await?;

    Ok(redirect!(index).with("status", status))
}

/// Never guessed: a scope that cannot be read must not become "every server".
async fn scope_of(input: &ScheduledCommandForm, rights: &Rights) -> laravel::Result<Scope> {
    let Some(scope) = Scope::parse(&input.scope) else {
        invalid!(scope => "Choisis où lancer la commande.");
    };

    if !rights.reaches(scope).await? {
        invalid!(scope => scope::out_of_reach(scope));
    }

    if let Some(id) = scope.server_id()
        && Server::find(id)
            .await?
            .is_some_and(|server| !server.connection.accepts_commands())
    {
        invalid!(scope => "Ce serveur n'envoie que ses métriques et refuse toute commande.");
    }

    Ok(scope)
}

fn next_run_of(input: &ScheduledCommandForm) -> laravel::Result<Option<Timestamp>> {
    let schedule = crate::models::Schedule {
        frequency: input.frequency,
        time: &input.time,
        weekday: input.weekday,
        month_day: input.month_day,
    };

    input
        .is_enabled
        .then(|| schedule.next_after(laravel::now().timestamp()))
        .transpose()
}

async fn form(command: Fields, logs: Vec<Outcome>, rights: &Rights) -> laravel::Result<View> {
    let scopes = scope::choices(rights).await?;
    let frequencies = Frequency::ALL.map(|frequency| (frequency, frequency.label()));

    Ok(view(
        "scheduled-commands.form",
        data! { command, logs, scopes, frequencies, weekdays => WEEKDAYS },
    ))
}
