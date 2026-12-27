//! The scripts the panel runs on a server to read its metrics.
//!
//! They print raw system files and command outputs, in sections introduced by
//! "@@name". All the interpretation happens in `ProbeReport`, where it is tested.
//!
//! They must run on any POSIX shell (dash, busybox ash), without root: what a server
//! does not offer is left out, never an error.

use crate::models::{CustomMetric, Server};
use crate::services::command_guard::CommandLimits;
use crate::support::posix;

/// `timeout` may be missing, and old versions of busybox expect other arguments.
const PRELUDE: &str = r#"
export LC_ALL=C
PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:/snap/bin"
has() { command -v "$1" >/dev/null 2>&1; }
section() { printf '\n@@%s\n' "$1"; }
kv() { printf '%s=%s\n' "$1" "$2"; }
if timeout 5 true >/dev/null 2>&1; then
    limit() { timeout "$@"; }
else
    limit() { shift; "$@"; }
fi
"#;

/// What every check reads. Counters only make sense as a difference: without a
/// recent reading to compare with, they are read twice, one second apart.
///
/// It runs every minute on every server, and starting a program costs more than reading a file:
/// `read` belongs to the shell, and a single awk goes through the longer files.
const METRICS: &str = r#"
first_line() { line=''; { IFS= read -r line < "$1"; } 2>/dev/null; }
section_of_line() { section "$1"; first_line "$2"; printf '%s\n' "$line"; }
section_of_files() {
    moment=$1; shift
    for file; do
        shift
        if [ -r "$file" ]; then set -- "$@" "$file"; fi
    done
    [ $# -gt 0 ] || return 0
    awk -v moment="$moment" '
        FNR == 1 {
            name = FILENAME
            sub(".*/", "", name)
            if (name == "dev") name = "netdev"
            printf "\n@@%s%s\n", name, (name == "meminfo" || name == "sockstat") ? "" : "_" moment
        }
        (name != "stat" && name != "snmp") || /^(cpu|ctxt|processes|procs_|Tcp:)/
    ' "$@" 2>/dev/null
}
read_counters() {
    section_of_line "uptime_$1" /proc/uptime
    section_of_files "$@"
}
set -- /proc/stat /proc/diskstats /proc/net/dev /proc/net/snmp
if [ "$read_twice" = 1 ]; then read_counters first "$@"; sleep 1; fi
read_counters last "$@" /proc/meminfo /proc/net/sockstat

section_of_line loadavg /proc/loadavg
section_of_line files /proc/sys/fs/file-nr
for resource in cpu memory io; do section_of_line "pressure_$resource" "/proc/pressure/$resource"; done
section temperature
for zone in /sys/class/thermal/thermal_zone*/temp; do first_line "$zone"; printf '%s\n' "$line"; done
section states
ps -eo stat= 2>/dev/null | awk '{ count[substr($1, 1, 1)]++ } END { for (state in count) print count[state], state }'
section users; who 2>/dev/null | wc -l

section disks
disks=$(limit 5 df -PTlk 2>/dev/null)
[ -n "$disks" ] || disks=$(limit 5 df -PTk 2>/dev/null)
[ -n "$disks" ] || disks=$(limit 5 df -Pk 2>/dev/null)
printf '%s\n' "$disks"
# df only sees what is mounted: a ZFS pool also holds volumes, such as the disks of virtual machines.
if [ -d /proc/spl/kstat/zfs ] && [ -c /dev/zfs ] && has zfs; then
    section zfs_pools; limit 5 zfs list -Hp -d 0 -o name,used,available 2>/dev/null
fi
section inodes
inodes=$(limit 5 df -Pli 2>/dev/null)
[ -n "$inodes" ] || inodes=$(limit 5 df -Pi 2>/dev/null)
printf '%s\n' "$inodes"

section failed_units
if [ -d /run/systemd/system ]; then limit 5 systemctl list-units --state=failed --no-legend --no-pager --plain 2>/dev/null; fi

address=$(hostname -I 2>/dev/null)
address=${address%% *}
[ -n "$address" ] || address=$(ip -o -4 addr show scope global 2>/dev/null | awk '{ sub("/.*", "", $4); print $4; exit }')

section facts
first_line /proc/sys/kernel/hostname; kv hostname "${line:-$(uname -n)}"
kv os "$( (. /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-}") 2>/dev/null )"
first_line /proc/sys/kernel/osrelease; release=${line:-$(uname -r)}; kv kernel "$release"
kv arch "$(uname -m)"
kv cores "$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo)"
kv ip "$address"
if has docker; then kv docker 1; else kv docker 0; fi
if [ -d /run/systemd/system ]; then kv systemd 1; else kv systemd 0; fi
reboot=0
if [ -f /var/run/reboot-required ]; then reboot=1; fi
# Not every distribution leaves that file: a kernel newer than the one that runs says the same.
if [ -f "/boot/vmlinuz-$release" ]; then
    for kernel in /boot/vmlinuz-*-"${release##*-}"; do
        if [ "$kernel" -nt "/boot/vmlinuz-$release" ]; then reboot=1; fi
    done
fi
kv reboot_required "$reboot"
kv time "$(date +%s)"
"#;

/// An account may use Docker on its own, or only through sudo.
const DOCKER_COMMAND: &str = r#"
run_docker() {
    limit 10 docker "$@" 2>/dev/null && return
    [ -z "$as_root" ] || limit 10 $as_root docker "$@" 2>/dev/null
}
"#;

/// What is only worth its cost once a minute, and must never make a server look offline.
const CONTAINERS: &str = r#"
if has docker; then
    section containers; run_docker ps -a --format '{{.Names}}|{{.Status}}'
    section container_stats; run_docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}'
fi
"#;

/// What changes slowly: hardware, addresses, open ports, accounts and pending updates.
///
/// The section of the updates is only printed when the package manager answered: an empty
/// one means that everything is up to date. `check-update` ends with 100 when it found some.
///
/// Asking apt is by far the most expensive thing done here, for an answer that only changes with its
/// files: `updates_stamp` sums them up, and `updates_same` says that they are those of `known_updates`.
const INVENTORY: &str = r#"
first_line() { head -n 1 "$1" 2>/dev/null; }
processor=$(awk -F': *' '/^(model name|Model|Hardware)/ { print $2; exit }' /proc/cpuinfo 2>/dev/null)
[ -n "$processor" ] || processor=$(lscpu 2>/dev/null | awk -F': *' '/^Model name/ { print $2; exit }')
timezone=$(readlink /etc/localtime 2>/dev/null | sed 's|.*zoneinfo/||')
[ -n "$timezone" ] || timezone=$(first_line /etc/timezone)

section hardware
kv processor "$processor"
kv vendor "$(first_line /sys/class/dmi/id/sys_vendor)"
kv product "$(first_line /sys/class/dmi/id/product_name)"
kv virtualization "$(systemd-detect-virt 2>/dev/null)"
kv timezone "$timezone"
if has docker; then kv docker "$(run_docker version --format '{{.Server.Version}}' | awk 'NF { print; exit }')"; fi
if has dpkg-query; then kv packages "$(dpkg-query -W -f '${db:Status-Abbrev}\n' 2>/dev/null | grep -c '^.i')"
elif has rpm; then kv packages "$(limit 20 rpm -qa 2>/dev/null | wc -l)"
elif has apk; then kv packages "$(apk info 2>/dev/null | wc -l)"
fi

section block_devices; lsblk -dnbo NAME,SIZE,TYPE,MODEL 2>/dev/null
section addresses; ip -o addr show 2>/dev/null

if has ss; then
    section ports; limit 5 $as_root ss -tulnp 2>/dev/null || limit 5 ss -tuln 2>/dev/null
elif has netstat; then
    section ports_netstat; limit 5 $as_root netstat -tulnp 2>/dev/null || limit 5 netstat -tuln 2>/dev/null
fi

section accounts
accounts=$(limit 5 getent passwd 2>/dev/null) || accounts=$(cat /etc/passwd)
printf '%s\n' "$accounts" | awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ { print $1 "|" $3 "|" $7 }'

if has apt-get; then
    # When the server last asked what is new: apt answers from what it knew then. 0 when it never did.
    section updates_read_at
    if [ -n "$(find /var/lib/apt/lists -maxdepth 1 -name '*_Packages*' 2>/dev/null | head -n 1)" ]; then
        stat -c %Y /var/lib/apt/lists /var/lib/apt/lists/partial /var/lib/apt/periodic/update-success-stamp 2>/dev/null |
            awk '$1 > last { last = $1 } END { if (NR) print last }'
    else
        echo 0
    fi
    stamp=$(stat -c '%n %Y %s' /var/lib/apt/lists /var/lib/dpkg/status /etc/apt /etc/apt/apt.conf.d \
        /etc/apt/preferences.d /etc/apt/sources.list.d 2>/dev/null | cksum 2>/dev/null)
    section updates_stamp; printf '%s\n' "$stamp"
    if [ -n "$stamp" ] && [ "$stamp" = "$known_updates" ]; then
        section updates_same
    elif updates=$(limit 45 apt-get -s -o Debug::NoLocking=true -o APT::Get::Upgrade-Allow-New=true upgrade 2>/dev/null); then
        section updates_apt; printf '%s\n' "$updates" | grep '^Inst '
    fi
elif has dnf || has yum; then
    if has dnf; then manager=dnf; else manager=yum; fi
    updates=$(limit 45 "$manager" -q check-update 2>/dev/null)
    case $? in 0|100) section updates_dnf; printf '%s\n' "$updates" ;; esac
elif has apk; then
    if updates=$(limit 45 apk version -l '<' 2>/dev/null); then
        section updates_apk; printf '%s\n' "$updates"
    fi
fi
"#;

/// `read_twice`: whether there is no recent reading to compare the counters with.
pub fn metrics(read_twice: bool) -> String {
    wrap(&format!("{PRELUDE}read_twice={}\n{METRICS}", u8::from(read_twice)))
}

pub fn extras(server: &Server, custom_metrics: &[CustomMetric]) -> String {
    let mut script = format!("{PRELUDE}{}{DOCKER_COMMAND}{CONTAINERS}", as_root(server));

    for metric in custom_metrics {
        let limits = metric.limits();
        let command = if limits == CommandLimits::default() {
            format!("sh -c {}", posix::quote(&metric.command))
        } else {
            limits.command(server, &metric.command)
        };

        script.push_str(&format!(
            "section custom_{}; limit 10 {command} </dev/null 2>/dev/null | head -c 200\n",
            metric.id,
        ));
    }

    wrap(&script)
}

pub fn inventory(server: &Server) -> String {
    let known_updates = server
        .inventory
        .as_ref()
        .and_then(|inventory| inventory.updates_stamp.as_deref());
    let known_updates = posix::quote(known_updates.unwrap_or_default());

    wrap(&format!(
        "{PRELUDE}{}known_updates={known_updates}\n{DOCKER_COMMAND}{INVENTORY}",
        as_root(server)
    ))
}

/// The probe that an agent keeps on its server, to run without asking the panel. Its argument is `read_twice`.
pub fn bundled_metrics() -> String {
    format!("{PRELUDE}read_twice=${{1:-0}}\n{METRICS}")
}

/// Like `inventory`, for an agent whose account has no privileges. Its argument is `known_updates`.
pub fn bundled_inventory() -> String {
    format!("{PRELUDE}as_root=''\nknown_updates=${{1:-}}\n{DOCKER_COMMAND}{INVENTORY}")
}

fn as_root(server: &Server) -> String {
    format!("as_root='{}'\n", if server.needs_sudo() { "sudo -n" } else { "" })
}

/// The shell reads the script from its standard input. The braces make it read everything before
/// it starts, and keep the commands away from that input: one that reads it would swallow the rest.
fn wrap(script: &str) -> String {
    posix::script(&format!("{{\n{script}\n}} </dev/null\n"))
}
