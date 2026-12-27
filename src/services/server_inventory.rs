//! Lists what runs on a server (systemd services, Docker containers and processes) and acts on it.

use std::sync::LazyLock;
use std::time::Duration;

use laravel::prelude::*;
use laravel::validation::{Field, RuleError, ValidationRule};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::models::{Server, User};
use crate::services::server_commander;
use crate::services::ssh::{CommandResult, ServerConnectionError, ServerConnector};
use crate::support::posix;

const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest error message of a server, in characters, shown on a page.
const MAX_REASON_LENGTH: usize = 300;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Service {
    pub unit: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all(deserialize = "PascalCase"))]
pub struct Container {
    #[serde(rename(deserialize = "ID"))]
    pub id: String,
    #[serde(default, rename(deserialize = "Names"))]
    pub name: String,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub ports: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Process {
    pub pid: String,
    pub user: String,
    pub cpu: String,
    pub memory: String,
    pub command: String,
}

/// What can be done to a service or a container.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    Start,
    Stop,
    Restart,
}

impl PowerAction {
    fn verb(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }

    fn past_participle(self) -> &'static str {
        match self {
            Self::Start => "démarré",
            Self::Stop => "arrêté",
            Self::Restart => "redémarré",
        }
    }
}

/// Validates the name of a systemd service. The first character cannot be a dash,
/// which systemctl would read as an option.
pub struct ServiceName;

impl ServiceName {
    fn accepts(name: &str) -> bool {
        static PATTERN: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9@_.:\\][A-Za-z0-9@_.:\\-]{0,199}\.service\z").unwrap());

        PATTERN.is_match(name)
    }
}

impl ValidationRule for ServiceName {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        accept_name(field, Self::accepts)
    }
}

/// Validates the name or the ID of a Docker container.
pub struct ContainerName;

impl ContainerName {
    fn accepts(name: &str) -> bool {
        static PATTERN: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\z").unwrap());

        PATTERN.is_match(name)
    }
}

impl ValidationRule for ContainerName {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        accept_name(field, Self::accepts)
    }
}

fn accept_name(field: &Field<'_>, accepts: fn(&str) -> bool) -> Result<(), RuleError> {
    match field.value.and_then(|value| value.as_str()) {
        Some(name) if accepts(name) => Ok(()),
        _ => Err(field.reject("The :attribute field format is invalid.")),
    }
}

pub async fn services(server: &Server) -> laravel::Result<Result<Vec<Service>, ServerConnectionError>> {
    let command = "systemctl list-units --type=service --all --no-legend --no-pager --plain";

    Ok(read_successfully(server, command)
        .await?
        .map(|output| parse_services(&output)))
}

/// `unit` must have passed the `ServiceName` rule.
pub async fn service_logs(server: &Server, unit: &str) -> laravel::Result<Result<String, ServerConnectionError>> {
    let command = format!("journalctl -u {} -n 200 --no-pager", posix::quote(unit));

    read_logs(server, &command).await
}

/// `unit` must have passed the `ServiceName` rule.
pub async fn control_service(
    server: &Server,
    user: &User,
    action: PowerAction,
    unit: &str,
) -> laravel::Result<Result<String, String>> {
    control(server, user, "systemctl", action, unit).await
}

pub async fn containers(server: &Server) -> laravel::Result<Result<Vec<Container>, ServerConnectionError>> {
    let command = server_commander::privileged(server, "docker ps -a --no-trunc --format '{{json .}}'");

    Ok(read_successfully(server, &command)
        .await?
        .map(|output| parse_containers(&output)))
}

/// `container` must have passed the `ContainerName` rule.
pub async fn container_logs(
    server: &Server,
    container: &str,
) -> laravel::Result<Result<String, ServerConnectionError>> {
    read_logs(server, &format!("docker logs --tail 200 {}", posix::quote(container))).await
}

/// `container` must have passed the `ContainerName` rule.
pub async fn control_container(
    server: &Server,
    user: &User,
    action: PowerAction,
    container: &str,
) -> laravel::Result<Result<String, String>> {
    control(server, user, "docker", action, container).await
}

/// The processes that use the most CPU.
pub async fn processes(server: &Server) -> laravel::Result<Result<Vec<Process>, ServerConnectionError>> {
    let command = "ps -eo pid,user,pcpu,pmem,comm --sort=-pcpu | head -n 13";

    Ok(read_successfully(server, command)
        .await?
        .map(|output| parse_processes(&output)))
}

/// What a server printed when it refused a command, short enough for a page.
pub fn reason(result: &CommandResult) -> String {
    result.output.trim().limit(MAX_REASON_LENGTH)
}

/// Run a recorded command. Both results are sentences for the person who asked.
async fn control(
    server: &Server,
    user: &User,
    program: &'static str,
    action: PowerAction,
    name: &str,
) -> laravel::Result<Result<String, String>> {
    let command = server_commander::privileged(server, &format!("{program} {} {}", action.verb(), posix::quote(name)));

    let result = match server_commander::run(server, Some(user), &command, None).await? {
        Ok(result) => result,
        Err(error) => return Ok(Err(error.to_string())),
    };

    if result.is_successful() {
        return Ok(Ok(format!("{name} a été {}.", action.past_participle())));
    }

    let reason = match reason(&result) {
        reason if reason.is_empty() => "la commande a échoué.".to_owned(),
        reason => reason,
    };

    Ok(Err(format!("{name} : {reason}")))
}

/// The output of a command that only reads, or a sentence that says why there is none. Nothing is recorded.
pub async fn read_successfully(
    server: &Server,
    command: &str,
) -> laravel::Result<Result<String, ServerConnectionError>> {
    Ok(read(server, command).await?.and_then(|result| {
        if result.is_successful() {
            return Ok(result.output);
        }

        let reason = if result.timed_out {
            "délai dépassé".to_owned()
        } else {
            reason(&result)
        };

        Err(ServerConnectionError::Failed(if reason.is_empty() {
            "La commande a échoué sur le serveur.".to_owned()
        } else {
            format!("La commande a échoué sur le serveur : {reason}")
        }))
    }))
}

/// The output of a command that prints logs, or the reason why it could not.
async fn read_logs(server: &Server, command: &str) -> laravel::Result<Result<String, ServerConnectionError>> {
    let command = format!("{} 2>&1", server_commander::privileged(server, command));

    Ok(read(server, &command).await?.map(|result| result.output))
}

async fn read(server: &Server, command: &str) -> laravel::Result<Result<CommandResult, ServerConnectionError>> {
    let connector = laravel::resolve::<dyn ServerConnector>().await?;

    Ok(connector.run(server, command, None, Some(READ_TIMEOUT)).await)
}

/// Read the output of `systemctl list-units --plain --no-legend`, problems first.
fn parse_services(output: &str) -> Vec<Service> {
    let mut services: Vec<Service> = output.lines().filter_map(parse_service).collect();

    services.sort_by(|a, b| (rank(a), &a.unit).cmp(&(rank(b), &b.unit)));

    services
}

fn parse_service(line: &str) -> Option<Service> {
    let line = line.trim_start_matches(|character: char| character.is_whitespace() || "●○×*".contains(character));
    let [unit, load, active, sub, description] = columns(line);

    if !unit.ends_with(".service") || load == "not-found" || sub.is_empty() {
        return None;
    }

    Some(Service {
        unit: unit.to_owned(),
        load: load.to_owned(),
        active: active.to_owned(),
        sub: sub.to_owned(),
        description: description.to_owned(),
    })
}

fn rank(service: &Service) -> u8 {
    match (service.active.as_str(), service.sub.as_str()) {
        ("failed", _) => 0,
        (_, "running") => 1,
        ("active", _) => 2,
        _ => 3,
    }
}

/// Read the output of `docker ps --format '{{json .}}'`, sorted by name.
fn parse_containers(output: &str) -> Vec<Container> {
    let mut containers: Vec<Container> = output
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();

    containers.sort_by(|a, b| a.name.cmp(&b.name));

    containers
}

/// Read the output of `ps -eo pid,user,pcpu,pmem,comm`, skipping its header.
fn parse_processes(output: &str) -> Vec<Process> {
    output.lines().filter_map(parse_process).collect()
}

fn parse_process(line: &str) -> Option<Process> {
    let [pid, user, cpu, memory, command] = columns(line);

    if command.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }

    Some(Process {
        pid: pid.to_owned(),
        user: user.to_owned(),
        cpu: cpu.to_owned(),
        memory: memory.to_owned(),
        command: command.to_owned(),
    })
}

/// Split a line in four words and the rest. Missing columns are empty.
fn columns(line: &str) -> [&str; 5] {
    let mut rest = line.trim();
    let mut next_word = || {
        let (word, others) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        rest = others.trim_start();

        word
    };
    let words = [next_word(), next_word(), next_word(), next_word()];

    [words[0], words[1], words[2], words[3], rest]
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNITS: &str = include_str!("../../tests/fixtures/systemctl-list-units.txt");
    const CONTAINERS: &str = include_str!("../../tests/fixtures/docker-ps.txt");

    #[test]
    fn services_are_listed_with_failures_first_then_running_ones() {
        let services = parse_services(UNITS);
        let units: Vec<&str> = services.iter().map(|service| service.unit.as_str()).collect();

        assert_eq!(
            units,
            [
                "backup.service",
                "cron.service",
                "getty@tty1.service",
                "nginx.service",
                "apparmor.service",
                "mysql.service",
            ]
        );
    }

    #[test]
    fn a_service_has_its_state_and_description() {
        assert_eq!(
            parse_services(UNITS)[0],
            Service {
                unit: "backup.service".into(),
                load: "loaded".into(),
                active: "failed".into(),
                sub: "failed".into(),
                description: "Nightly backup".into(),
            }
        );
    }

    #[test]
    fn a_service_may_have_no_description() {
        let services = parse_services("a.service loaded active running\nb.service loaded active\n\n");

        assert_eq!(services.len(), 1);
        assert_eq!(services[0].description, "");
    }

    #[test]
    fn containers_are_listed_by_name_without_the_lines_that_are_not_json() {
        let containers = parse_containers(CONTAINERS);
        let names: Vec<&str> = containers.iter().map(|container| container.name.as_str()).collect();

        assert_eq!(names, ["app-web", "redis", "worker"]);
        assert_eq!(
            containers[2],
            Container {
                id: "9f8e7d6c5b4a".into(),
                name: "worker".into(),
                image: "app:latest".into(),
                state: "exited".into(),
                status: "Exited (1) 2 hours ago".into(),
                ports: String::new(),
            }
        );
    }

    #[test]
    fn processes_are_listed_without_the_header_line() {
        let processes = parse_processes(
            "    PID USER     %CPU %MEM COMMAND\n   1234 www-data 12.5  3.1 php-fpm8.4\n      1 root      0.0  0.1 tmux: server\n",
        );
        let process = |pid: &str, user: &str, cpu: &str, memory: &str, command: &str| Process {
            pid: pid.into(),
            user: user.into(),
            cpu: cpu.into(),
            memory: memory.into(),
            command: command.into(),
        };

        assert_eq!(
            processes,
            [
                process("1234", "www-data", "12.5", "3.1", "php-fpm8.4"),
                process("1", "root", "0.0", "0.1", "tmux: server"),
            ]
        );
    }

    #[test]
    fn service_names_accept_only_systemd_unit_characters() {
        for name in [
            "nginx.service",
            "getty@tty1.service",
            r"systemd-fsck@dev-disk-by\x2duuid-1234.service",
        ] {
            assert!(ServiceName::accepts(name), "{name}");
        }

        for name in [
            "nginx.service; rm -rf /",
            "$(reboot).service",
            "it's.service",
            "../nginx.service",
            "nginx*.service",
            "nginx.socket",
            "nginx.service\n",
            "a\nb.service",
            "-H.service",
            "--root=x.service",
            ".service",
            "",
        ] {
            assert!(!ServiceName::accepts(name), "{name}");
        }
    }

    #[test]
    fn container_names_accept_only_docker_name_characters() {
        for name in ["app-web", "0a1b2c3d4e5f", &"a".repeat(128)] {
            assert!(ContainerName::accepts(name), "{name}");
        }

        for name in ["-rm", "--all", "web; reboot", "web`id`", "web\n", "", &"a".repeat(129)] {
            assert!(!ContainerName::accepts(name), "{name}");
        }
    }
}
