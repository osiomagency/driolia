//! What the accounts that may run commands, but not as root, run on the servers.
//!
//! Reading the text of a command to refuse the dangerous ones would stop nobody: there are a thousand ways to write
//! `rm -rf`. The server refuses instead. Their commands run under a number that owns nothing there, with no privilege
//! and no way to gain any, so that they can look but only change what every account of the server may already change.

use crate::models::Server;
use crate::support::posix;

/// Between the ranges that systemd and the distributions give out: no account, file or service has it.
const USER_ID: u32 = 61_100;

/// The name shown in place of that number, which has none on the server.
pub const NAME: &str = "invite";

/// Without `setpriv` nothing runs at all. `exec` leaves no shell of root behind on the terminal, `env -i` keeps the
/// environment of root to itself, and the limits keep one command from filling the disk or the process table.
const SCRIPT: &str = r#"for tool in setpriv prlimit; do
    command -v "$tool" >/dev/null 2>&1 && continue
    echo "Il manque la commande $tool (paquet util-linux) sur ce serveur : ton rôle ne peut rien y lancer." >&2
    exit 126
done
cd / || exit 126
exec {as_root}prlimit --nproc=256 --fsize=536870912 --core=0 nice -n 5 \
    setpriv --reuid={user_id} --regid={user_id} --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all \
    env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp TERM="${TERM:-dumb}" \
    LC_CTYPE=C.UTF-8 USER={name} LOGNAME={name} HISTFILE=/dev/null PS1='{name}@\h:\w\$ ' sh -c "$1""#;

/// This script for `sh`, for any shell the panel may land in.
pub fn run(server: &Server, script: &str) -> String {
    let start = SCRIPT
        .replace("{as_root}", if server.needs_sudo() { "sudo -n " } else { "" })
        .replace("{user_id}", &USER_ID.to_string())
        .replace("{name}", NAME);

    format!("sh -c {} driolia {}", posix::quote(&start), posix::quote(script))
}
