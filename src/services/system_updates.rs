//! Installs the pending updates of a server.

use crate::models::{Connection, Server};
use crate::services::server_commander;

/// Holds no single quote: it is passed to `sh -c` between single quotes.
///
/// A new kernel is a new package, which a plain `upgrade` holds back. As a setting rather than
/// `--with-new-pkgs`, an apt too old to know it goes on without.
const INSTALL: &str = r#"
if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update &&
        apt-get -y -o APT::Get::Upgrade-Allow-New=true -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade
elif command -v dnf >/dev/null 2>&1; then
    dnf -y upgrade
elif command -v yum >/dev/null 2>&1; then
    yum -y update
elif command -v apk >/dev/null 2>&1; then
    apk update && apk upgrade
else
    echo "Gestionnaire de paquets non reconnu."
    exit 1
fi
"#;

pub fn install_command(server: &Server) -> String {
    unattended(server, "Installer les mises à jour", INSTALL)
}

/// The label names it in the history of the server. The script holds no single quote.
///
/// A package manager cut in the middle leaves the server half updated: it works on its own, writing
/// to a file, and the panel only follows that file. Losing the connection stops nothing.
pub fn unattended(server: &Server, label: &str, script: &str) -> String {
    let install = server_commander::privileged(server, &format!("sh -c '{script}'"));
    // An agent stops everything a command started once its time is over, but only in its own session.
    let detached = if server.connection == Connection::Agent {
        "setsid "
    } else {
        ""
    };

    format!(
        r#"# {label}
log=$(mktemp) || exit 1
nohup {detached}{install} >"$log" 2>&1 </dev/null &
work=$!
tail -n +1 -f "$log" 2>/dev/null &
follow=$!
wait "$work"
code=$?
sleep 1
kill "$follow" 2>/dev/null
rm -f "$log"
exit "$code""#
    )
}
