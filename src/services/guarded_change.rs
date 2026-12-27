//! Changes that could cut the panel off from a server: its firewall, its SSH settings.
//!
//! The server plans to undo the change by itself before making it. The panel then opens a new connection,
//! and only if it gets in does it cancel that plan. A mistake costs a minute, never the server.

use std::time::Duration;

use laravel::{str, task};
use tokio::time::{self, Instant};

use crate::models::{Server, User};
use crate::services::ssh::{CommandResult, ServerConnectionError, ServerConnector};
use crate::services::{server_commander, server_inventory};
use crate::support::posix;

/// How long the server waits for the panel to come back.
const UNDO_AFTER_SECONDS: u64 = 60;

/// Once it is over, no confirmation may start: the server is about to undo the change.
const CONFIRM_WITHIN: Duration = Duration::from_secs(35);
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_secs(2);

/// Three pieces of a shell script, run as root by `sh`. Every value in them must be quoted with `posix::quote`.
#[derive(Clone)]
pub struct GuardedChange {
    /// Names it in the history of the server: "Ouvrir le port 443".
    pub label: String,
    /// Copies what is about to change into the folder "$keep". The change is not made when it fails.
    pub save: String,
    pub apply: String,
    /// Puts back what "$keep" holds. It runs alone, up to a minute later, and must not rely on `apply` having ended.
    pub undo: String,
}

/// Make the change, or say why the server is as it was before.
///
/// It runs on its own: somebody who leaves the page would otherwise stop the panel from confirming the change.
pub async fn run(server: &Server, user: &User, change: &GuardedChange) -> laravel::Result<Result<(), String>> {
    let (server, user, change) = (server.clone(), user.clone(), change.clone());

    task::spawn(async move { make(&server, &user, &change).await }).await?
}

async fn make(server: &Server, user: &User, change: &GuardedChange) -> laravel::Result<Result<(), String>> {
    let id = str::random(12);
    let command = format!(
        "# {}\n{}",
        change.label.replace('\n', " "),
        server_commander::privileged(server, &format!("sh -c {}", posix::quote(&script(&id, change))))
    );

    match server_commander::run(server, Some(user), &command, None).await? {
        Ok(result) if result.is_successful() => {}
        // The script has undone what it had begun.
        Ok(result) if !result.timed_out && result.exit_code.is_some() => {
            return Ok(Err(server_inventory::reason(&result)));
        }
        Ok(_) | Err(_) => return Ok(Err(cut_off(server))),
    }

    Ok(if confirm(server, &id).await? {
        Ok(())
    } else {
        Err(cut_off(server))
    })
}

fn cut_off(server: &Server) -> String {
    format!(
        "{} n'a plus répondu après ce changement. Il l'annule tout seul en une minute : attends un peu, puis recharge la page.",
        server.name
    )
}

/// Come back through a new connection, the only proof that the door is still open.
async fn confirm(server: &Server, id: &str) -> laravel::Result<bool> {
    let connector = laravel::resolve::<dyn ServerConnector>().await?;
    let command = server_commander::privileged(server, &format!("sh -c {}", posix::quote(&confirmation(id))));
    let deadline = Instant::now() + CONFIRM_WITHIN;

    loop {
        let answer = time::timeout(
            CONFIRM_TIMEOUT,
            connector.run(server, &command, None, Some(CONFIRM_TIMEOUT)),
        )
        .await;

        match answer {
            Ok(Ok(result)) => return Ok(is_kept(&result)),
            Ok(Err(ServerConnectionError::HostKeyMismatch(_))) => return Ok(false),
            Ok(Err(_)) | Err(_) if Instant::now() + PAUSE >= deadline => return Ok(false),
            Ok(Err(_)) | Err(_) => time::sleep(PAUSE).await,
        }
    }
}

fn is_kept(result: &CommandResult) -> bool {
    result.is_successful()
}

/// Taking the plan away is a single `mv`: either the panel gets it or the server does, never both.
fn confirmation(id: &str) -> String {
    format!(
        r#"plan=/run/driolia-undo-{id}
mv "$plan" "$plan.kept" 2>/dev/null || exit 1
systemctl stop driolia-undo-{id}.timer 2>/dev/null
rm -rf "$plan.kept" "$plan.d""#
    )
}

fn script(id: &str, change: &GuardedChange) -> String {
    let GuardedChange { save, apply, undo, .. } = change;
    let undo = format!(
        r#"plan=/run/driolia-undo-{id}
keep="$plan.d"
mv "$plan" "$plan.running" 2>/dev/null || exit 0
{undo}
rm -rf "$plan.running" "$keep""#
    );

    format!(
        r#"umask 077
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
plan=/run/driolia-undo-{id}
keep="$plan.d"
for other in /run/driolia-undo-*; do
    [ -e "$other" ] || continue
    echo "Un autre changement est en cours sur ce serveur. Réessaie dans une minute."
    exit 1
done
mkdir "$keep" || exit 1
( set -e
{save}
)
if [ $? -ne 0 ]; then
    rm -rf "$keep"
    echo "L'état actuel n'a pas pu être sauvegardé : rien n'a été changé."
    exit 1
fi
printf '%s\n' {undo} > "$plan" || exit 1
if [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1; then
    systemd-run --quiet --collect --unit=driolia-undo-{id} --on-active={UNDO_AFTER_SECONDS} --timer-property=AccuracySec=1s /bin/sh "$plan" >/dev/null 2>&1
else
    setsid nohup sh -c "sleep {UNDO_AFTER_SECONDS}; sh $plan" >/dev/null 2>&1 </dev/null &
fi
if [ $? -ne 0 ]; then
    rm -rf "$plan" "$keep"
    echo "L'annulation automatique n'a pas pu être prévue : rien n'a été changé."
    exit 1
fi
( set -e
{apply}
)
code=$?
if [ "$code" -ne 0 ]; then
    sh "$plan" >/dev/null 2>&1
    systemctl stop driolia-undo-{id}.timer 2>/dev/null
fi
exit "$code""#,
        undo = posix::quote(&undo)
    )
}
