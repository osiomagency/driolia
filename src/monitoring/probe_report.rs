use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

use laravel::time::Timestamp;
use regex::Regex;

use crate::models::{
    AvailableUpdate, BlockDevice, Counters, Inventory, LoginAccount, NetworkAddress, OpenPort, Readings, ServerInfo,
};
use crate::monitoring::metric_catalog;
use crate::services::ssh::ServerConnectionError;

/// Sectors in /proc/diskstats are always 512 bytes, whatever the disk.
const SECTOR_BYTES: f64 = 512.0;

/// How far the clocks of the server and of the panel may drift apart between two readings, in
/// seconds. Beyond that the server restarted in between, and its counters started over.
const CLOCK_TOLERANCE: f64 = 60.0;

/// The columns of a processor in /proc/stat: user, nice, system, idle, iowait, irq, softirq, steal.
const CPU_MODES: usize = 8;

/// Filesystems that hold no data of their own.
static IGNORED_FILESYSTEMS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"^(tmpfs|devtmpfs|ramfs|squashfs|overlay|aufs|iso9660|efivarfs|autofs|nsfs|shm|none|udev|fuse\..+)$")
});

static IGNORED_MOUNTS: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^/(snap|run|sys|proc|dev|boot/efi|var/lib/(docker|containers|kubelet))(/|$)"));

/// Whole disks only: counting partitions as well would count everything twice.
static DISK: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^(sd[a-z]+|vd[a-z]+|xvd[a-z]+[0-9]*|hd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)$"));

/// Interfaces created by containers and bridges, whose traffic is already counted on the real ones.
static IGNORED_INTERFACES: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"^(lo|veth.*|br-.*|docker[0-9]*|virbr.*|vnet.*|cali.*|cni.*|flannel.*|ifb.*|dummy.*|sit[0-9]+|tunl[0-9]+)$",
    )
});

static INTERFACE: LazyLock<Regex> = LazyLock::new(|| pattern(r"^\s*([^\s:|]+):\s*([0-9].*)$"));

/// The type is only there when df knows how to print it.
static TYPED_FILESYSTEM: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"^(?<device>.+?)\s+(?<type>\S+)\s+(?<total>[0-9]+)\s+(?<used>[0-9]+)\s+(?<free>-?[0-9]+)\s+[0-9]+%\s+(?<mount>/.*)$",
    )
});

static FILESYSTEM: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"^(?<device>.+?)\s+(?<total>[0-9]+)\s+(?<used>[0-9]+)\s+(?<free>-?[0-9]+)\s+[0-9]+%\s+(?<mount>/.*)$")
});

static INODES: LazyLock<Regex> = LazyLock::new(|| pattern(r"\s([0-9]+)%\s+(/.*)$"));
static TIME_WAIT: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?m)^TCP:.*\btw ([0-9]+)"));
static ZOMBIES: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?m)^\s*([0-9]+)\s+Z"));
static PRESSURE: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?m)^some .*avg60=([0-9.]+)"));
static SIZE: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?i)([0-9.]+)\s*([KMGT]?)(i?)B"));
static NUMBER: LazyLock<Regex> = LazyLock::new(|| pattern(r"-?[0-9]+(?:[.,][0-9]+)?"));

static ADDRESS: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[0-9]+:\s+(\S+)\s+inet6?\s+(\S+)"));
static PROCESS: LazyLock<Regex> = LazyLock::new(|| pattern(r#"\(\("([^"]+)""#));
static APT_UPDATE: LazyLock<Regex> = LazyLock::new(|| pattern(r"^Inst (\S+)(?: \[([^\]]*)\])? \((\S+)([^)]*)\)"));
static DNF_UPDATE: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^(\S+)\.(?:x86_64|aarch64|noarch|i686|armv7hl|ppc64le|s390x)\s+(\S+)\s+\S+$"));
static APK_UPDATE: LazyLock<Regex> = LazyLock::new(|| pattern(r"^(\S+)-([0-9]\S*)\s+<\s+(\S+)"));

fn pattern(pattern: &str) -> Regex {
    Regex::new(pattern).expect("the patterns of this file are valid")
}

/// The space of a ZFS pool, in bytes, shared by its datasets and its volumes.
struct Pool {
    used: f64,
    free: f64,
}

/// Which of the two readings of the counters. The first one is only there when no earlier
/// counters could be compared with.
#[derive(Clone, Copy)]
enum Moment {
    First,
    Last,
}

/// Reads what the probe scripts print and turns it into metrics and facts.
///
/// Nothing in there can be trusted: a missing, absurd or endless value is left out.
#[derive(Clone, Debug)]
pub struct ProbeReport {
    /// Raw text of each section, by name.
    sections: BTreeMap<String, String>,
}

impl ProbeReport {
    pub fn parse(output: &str) -> Self {
        let mut sections = BTreeMap::new();
        let mut current: Option<(String, String)> = None;

        for line in output.split(['\n', '\r']) {
            if let Some(name) = section_name(line) {
                sections.extend(current.replace((name.to_owned(), String::new())));
            } else if let Some((_, text)) = &mut current {
                // PostgreSQL refuses a text that holds a null character.
                text.extend(line.chars().filter(|character| *character != '\0'));
                text.push('\n');
            }
        }

        sections.extend(current);

        Self { sections }
    }

    /// Fails when the output is not the one a Linux server gives.
    pub fn ensure_linux(self) -> Result<Self, ServerConnectionError> {
        if self.memory("MemTotal").is_none() || self.uptime(Moment::Last).is_none() {
            return Err(ServerConnectionError::Failed(
                "Le serveur n'a pas renvoyé les métriques attendues (Linux requis).".to_owned(),
            ));
        }

        Ok(self)
    }

    pub fn facts(&self) -> ServerInfo {
        let facts = self.pairs("facts");
        let read = |key: &str| facts.get(key).copied().unwrap_or_default().to_owned();
        let os = read("os");

        ServerInfo {
            hostname: read("hostname"),
            os: if os.is_empty() { "Linux".to_owned() } else { os },
            kernel: read("kernel"),
            arch: read("arch"),
            cores: self.cores(),
            ip: read("ip"),
            has_docker: self.is_set("docker"),
            has_systemd: self.is_set("systemd"),
            failed_units: self.failed_units(),
        }
    }

    /// The last counters of the report, `read_at` left at zero.
    pub fn counters(&self) -> Option<Counters> {
        self.counters_at(Moment::Last)
    }

    /// Every metric that can be read from the report. The first reading of this report is the
    /// baseline when None. `panel_time` is the Unix time of the panel when the report arrived.
    pub fn readings(&self, baseline: Option<&Counters>, panel_time: i64) -> Readings {
        let mut readings = Readings::new();
        let mut add = |key: &str, value: Option<f64>| {
            if let Some(value) = value.filter(|value| value.is_finite()) {
                readings.insert(key.to_owned(), rounded(value));
            }
        };

        add("up", Some(1.0));
        add("system.uptime", self.uptime(Moment::Last).map(f64::trunc));
        add(
            "system.reboot_required",
            Some(f64::from(u8::from(self.is_set("reboot_required")))),
        );

        self.read_load(&mut add);
        self.read_memory(&mut add);
        self.read_disk_space(&mut add);
        self.read_system(panel_time, &mut add);

        let before = match baseline {
            Some(baseline) => Some(baseline.clone()).filter(|baseline| self.continues(baseline, panel_time)),
            None => self.counters_at(Moment::First),
        };

        if let (Some(before), Some(after)) = (before, self.counters()) {
            read_rates(&before, &after, &mut add);
        }

        readings
    }

    /// Container counts and usage, from the extras script.
    pub fn container_readings(&self) -> Readings {
        let mut readings = Readings::new();
        let (mut running, mut stopped, mut unhealthy) = (0.0, 0.0, 0.0);

        for line in self.lines("containers") {
            let status = line.split_once('|').map_or("", |(_, status)| status);

            if status.starts_with("Up") {
                running += 1.0;
            } else {
                stopped += 1.0;
            }

            if status.contains("(unhealthy)") || status.starts_with("Restarting") {
                unhealthy += 1.0;
            }
        }

        if running + stopped == 0.0 {
            return readings;
        }

        readings.insert("docker.running".to_owned(), running);
        readings.insert("docker.stopped".to_owned(), stopped);
        readings.insert("docker.unhealthy".to_owned(), unhealthy);

        for line in self.lines("container_stats") {
            let mut columns = line.split('|');
            let (name, cpu, memory) = (columns.next(), columns.next(), columns.next());
            let cpu = cpu.and_then(|cpu| decimal(cpu.trim().trim_end_matches('%')));

            if let (Some(name), Some(cpu)) = (name.filter(|name| !name.is_empty()), cpu) {
                let used = memory.and_then(|memory| memory.split('/').next()).unwrap_or_default();

                readings.insert(format!("docker.cpu[{name}]"), rounded(cpu));
                readings.insert(format!("docker.memory[{name}]"), bytes(used));
            }
        }

        readings
    }

    /// The first number each custom command printed.
    pub fn custom_readings(&self) -> Readings {
        self.sections
            .iter()
            .filter_map(|(section, text)| {
                let id: i64 = section.strip_prefix("custom_")?.parse().ok()?;
                let number = NUMBER.find(text)?.as_str().replace(',', ".");

                Some((format!("{}[{id}]", metric_catalog::CUSTOM), decimal(&number)?))
            })
            .collect()
    }

    pub fn inventory(&self) -> Inventory {
        Inventory {
            hardware: self
                .pairs("hardware")
                .into_iter()
                .filter(|(_, value)| !value.is_empty() && *value != "none")
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .collect(),
            disks: self.block_devices(),
            addresses: self.addresses(),
            ports: self.ports(),
            accounts: self.accounts(),
            updates: self.updates(),
            updates_read_at: self.updates_read_at(),
            updates_stamp: self.updates_stamp(),
        }
    }

    /// Whether the updates are those of the stamp that was given to the script.
    pub fn has_same_updates(&self) -> bool {
        self.sections.contains_key("updates_same")
    }

    fn read_load(&self, add: &mut impl FnMut(&str, Option<f64>)) {
        let columns: Vec<_> = self.text("loadavg").split_whitespace().collect();

        let [one, five, fifteen, processes, ..] = columns[..] else {
            return;
        };
        let five = decimal(five);

        add("load.1", decimal(one));
        add("load.5", five);
        add("load.15", decimal(fifteen));
        add("load.per_core", five.map(|load| load / self.cores() as f64));
        add(
            "process.total",
            processes.split_once('/').and_then(|(_, total)| decimal(total)),
        );
    }

    fn read_memory(&self, add: &mut impl FnMut(&str, Option<f64>)) {
        let read = |name: &str| self.memory(name).unwrap_or(0.0);
        let total = read("MemTotal");
        let cached = read("Buffers") + read("Cached") + read("SReclaimable");
        let available = self
            .memory("MemAvailable")
            .unwrap_or_else(|| total.min(read("MemFree") + cached));
        let used = (total - available).max(0.0);

        add("memory.total", Some(total));
        add("memory.used", Some(used));
        add("memory.available", Some(available));
        add("memory.cached", Some(cached));
        add("memory.used_percent", percent(used, total));

        let swap_total = read("SwapTotal");

        if swap_total > 0.0 {
            let swap_used = (swap_total - read("SwapFree")).max(0.0);

            add("swap.total", Some(swap_total));
            add("swap.used", Some(swap_used));
            add("swap.used_percent", percent(swap_used, swap_total));
        }
    }

    fn read_disk_space(&self, add: &mut impl FnMut(&str, Option<f64>)) {
        let lines: Vec<_> = self.lines("disks").collect();
        let has_type = lines
            .first()
            .is_some_and(|header| header.split_whitespace().nth(1) == Some("Type"));
        let filesystem = if has_type { &*TYPED_FILESYSTEM } else { &*FILESYSTEM };
        let pools = self.zfs_pools();
        let mut devices = HashSet::new();
        let mut mounts = HashSet::new();
        let mut add_disk = |name: &str, total: f64, used: f64, free: f64| {
            add(&format!("disk.total[{name}]"), Some(total));
            add(&format!("disk.used[{name}]"), Some(used));
            add(&format!("disk.free[{name}]"), Some(free));
            // Like df: the space reserved for root counts neither as used nor as free.
            add(&format!("disk.used_percent[{name}]"), percent(used, used + free));
        };

        for columns in lines.iter().filter_map(|line| filesystem.captures(line)) {
            let (device, mount) = (&columns["device"], &columns["mount"]);
            let kind = columns.name("type").map_or(device, |kind| kind.as_str());
            let kilobytes = |name: &str| decimal(&columns[name]).map(|size| size.max(0.0) * 1024.0);

            let (Some(total), Some(used), Some(free)) = (kilobytes("total"), kilobytes("used"), kilobytes("free"))
            else {
                continue;
            };

            // The datasets of a ZFS pool share its space, unless a quota leaves them less of it.
            let pool = device
                .split('/')
                .next()
                .and_then(|name| pools.get_key_value(name))
                .filter(|(_, pool)| free >= pool.free * 0.99);
            let device = pool.map_or(device, |(name, _)| name);

            // The same device mounted twice is one disk: the first mount is the main one.
            if total == 0.0
                || IGNORED_FILESYSTEMS.is_match(kind)
                || IGNORED_MOUNTS.is_match(mount)
                || !devices.insert(device.to_owned())
            {
                continue;
            }

            mounts.insert(mount.to_owned());

            match pool {
                Some((_, pool)) => add_disk(mount, pool.used + pool.free, pool.used, pool.free),
                None => add_disk(mount, total, used, free),
            }
        }

        // A pool may hold volumes only, with nothing mounted.
        for (name, pool) in &pools {
            if !devices.contains(name) {
                add_disk(name, pool.used + pool.free, pool.used, pool.free);
            }
        }

        for columns in self.lines("inodes").filter_map(|line| INODES.captures(line)) {
            if mounts.contains(&columns[2]) {
                add(&format!("disk.inodes_percent[{}]", &columns[2]), decimal(&columns[1]));
            }
        }
    }

    fn zfs_pools(&self) -> BTreeMap<String, Pool> {
        self.lines("zfs_pools")
            .filter_map(|line| {
                let mut columns = line.split('\t');
                let name = columns.next()?.to_owned();
                let used = decimal(columns.next()?)?;
                let free = decimal(columns.next()?)?;

                (used + free > 0.0).then_some((name, Pool { used, free }))
            })
            .collect()
    }

    fn read_system(&self, panel_time: i64, add: &mut impl FnMut(&str, Option<f64>)) {
        let first_number = |pattern: &Regex, section: &str| {
            pattern
                .captures(self.text(section))
                .and_then(|captures| decimal(&captures[1]))
        };
        let has_states = self.lines("states").next().is_some();
        let hottest = self
            .lines("temperature")
            .filter_map(|line| decimal(line.trim()))
            .map(|millidegrees| millidegrees / 1000.0)
            .filter(|degrees| *degrees > 0.0 && *degrees < 150.0)
            .reduce(f64::max);
        let server_time = self.pairs("facts").get("time").map_or(0, |time| integer(time));

        add(
            "tcp.established",
            self.tcp(Moment::Last, "CurrEstab").map(|count| count as f64),
        );
        add("tcp.time_wait", first_number(&TIME_WAIT, "sockstat"));
        add("process.running", self.stat("procs_running"));
        add("process.blocked", self.stat("procs_blocked"));
        add(
            "process.zombies",
            has_states.then(|| first_number(&ZOMBIES, "states").unwrap_or(0.0)),
        );
        add(
            "system.open_files",
            self.text("files").split_whitespace().next().and_then(decimal),
        );
        add("system.users", Some(integer(self.text("users")) as f64));
        add("system.temperature", hottest);
        add(
            "system.clock_offset",
            (server_time > 0).then(|| server_time.saturating_sub(panel_time) as f64),
        );
        add(
            "services.failed",
            self.is_set("systemd").then(|| self.failed_units().len() as f64),
        );
        add("pressure.cpu", first_number(&PRESSURE, "pressure_cpu"));
        add("pressure.memory", first_number(&PRESSURE, "pressure_memory"));
        add("pressure.io", first_number(&PRESSURE, "pressure_io"));
    }

    /// Whether the server kept running since these earlier counters were read. An uptime that
    /// grew is not enough: it may have restarted long ago, soon after they were read.
    fn continues(&self, earlier: &Counters, panel_time: i64) -> bool {
        let Some(uptime) = self.uptime(Moment::Last) else {
            return false;
        };

        if earlier.read_at == 0 {
            return true;
        }

        let elapsed = panel_time.saturating_sub(earlier.read_at) as f64;

        (uptime - earlier.uptime - elapsed).abs() <= CLOCK_TOLERANCE
    }

    fn counters_at(&self, moment: Moment) -> Option<Counters> {
        let mut counters = Counters {
            uptime: self.uptime(moment)?,
            disks: self.disk_counters(moment),
            interfaces: self.interface_counters(moment),
            retransmits: self.tcp(moment, "RetransSegs"),
            ..Counters::default()
        };

        for line in self.lines(moment.section("stat_first", "stat_last")) {
            let mut columns = line.split_whitespace();
            let name = columns.next().unwrap_or_default();

            match name {
                "ctxt" => counters.switches = columns.next().map_or(0, integer),
                "processes" => counters.forks = columns.next().map_or(0, integer),
                _ if name.starts_with("cpu") => {
                    let modes = columns.take(CPU_MODES).map(integer).collect();

                    counters.cpu.insert(name.to_owned(), modes);
                }
                _ => {}
            }
        }

        Some(counters)
    }

    /// Reads, sectors read, writes, sectors written and busy milliseconds of each disk.
    fn disk_counters(&self, moment: Moment) -> BTreeMap<String, Vec<i64>> {
        let mut disks = BTreeMap::new();

        for line in self.lines(moment.section("diskstats_first", "diskstats_last")) {
            let columns: Vec<_> = line.split_whitespace().collect();

            let [_, _, name, reads, _, read, _, writes, _, written, _, _, busy, _, ..] = columns[..] else {
                continue;
            };
            let counters = [reads, read, writes, written, busy].map(integer);
            let was_used = counters[0] > 0 || counters[2] > 0;

            if was_used && DISK.is_match(name) {
                disks.insert(name.to_owned(), counters.to_vec());
            }
        }

        // Some clouds expose both xvda and xvda1: keep the partition only when the disk itself is missing.
        let names: HashSet<String> = disks.keys().cloned().collect();
        disks.retain(|name, _| {
            let disk = name.trim_end_matches(|character: char| character.is_ascii_digit());

            !name.starts_with("xvd") || disk == name || !names.contains(disk)
        });

        disks
    }

    /// Bytes, errors and drops received, then the same sent, of each interface.
    fn interface_counters(&self, moment: Moment) -> BTreeMap<String, Vec<i64>> {
        let mut interfaces = BTreeMap::new();

        for columns in self
            .lines(moment.section("netdev_first", "netdev_last"))
            .filter_map(|line| INTERFACE.captures(line))
        {
            let name = &columns[1];
            let counters: Vec<_> = columns[2].split_whitespace().map(integer).collect();

            let [
                received,
                _,
                errors_in,
                drops_in,
                _,
                _,
                _,
                _,
                sent,
                _,
                errors_out,
                drops_out,
                ..,
            ] = counters[..]
            else {
                continue;
            };

            if (received > 0 || sent > 0) && !IGNORED_INTERFACES.is_match(name) {
                interfaces.insert(
                    name.to_owned(),
                    vec![received, errors_in, drops_in, sent, errors_out, drops_out],
                );
            }
        }

        interfaces
    }

    fn failed_units(&self) -> Vec<String> {
        self.lines("failed_units")
            .filter_map(|line| line.trim_start_matches([' ', '\t', '●', '*']).split_whitespace().next())
            .map(str::to_owned)
            .collect()
    }

    fn block_devices(&self) -> Vec<BlockDevice> {
        self.lines("block_devices")
            .filter_map(|line| {
                let mut columns = line.split_whitespace();
                let (name, size, kind) = (columns.next()?, columns.next()?, columns.next()?);

                (kind == "disk").then(|| BlockDevice {
                    name: name.to_owned(),
                    size: integer(size),
                    model: columns.collect::<Vec<_>>().join(" "),
                })
            })
            .collect()
    }

    fn addresses(&self) -> Vec<NetworkAddress> {
        self.lines("addresses")
            .filter_map(|line| ADDRESS.captures(line))
            .filter(|columns| &columns[1] != "lo" && !columns[2].starts_with("fe80:"))
            .map(|columns| NetworkAddress {
                interface: columns[1].to_owned(),
                address: columns[2].to_owned(),
            })
            .collect()
    }

    fn ports(&self) -> Vec<OpenPort> {
        let from_ss = self.lines("ports").filter_map(|line| {
            let columns: Vec<_> = line.split_whitespace().collect();
            let process = PROCESS.captures(line).map(|process| process[1].to_owned());

            open_port(columns.first()?, columns.get(4)?, process.unwrap_or_default())
        });
        let from_netstat = self.lines("ports_netstat").filter_map(|line| {
            let columns: Vec<_> = line.split_whitespace().collect();
            let process = columns.iter().skip(5).find_map(|column| column.split_once('/'));

            open_port(
                columns.first()?.trim_end_matches('6'),
                columns.get(3)?,
                process.map_or("", |(_, name)| name.trim_end_matches(':')).to_owned(),
            )
        });

        let mut ports: Vec<_> = from_ss.chain(from_netstat).collect();
        ports.sort_by(|a, b| (a.port, &a.protocol, &a.address).cmp(&(b.port, &b.protocol, &b.address)));
        ports.dedup_by(|a, b| (a.port, &a.protocol, &a.address) == (b.port, &b.protocol, &b.address));

        ports
    }

    fn accounts(&self) -> Vec<LoginAccount> {
        self.lines("accounts")
            .filter_map(|line| {
                let columns: Vec<_> = line.trim().split('|').collect();

                let [name, uid, shell] = columns[..] else {
                    return None;
                };

                (!name.is_empty()).then(|| LoginAccount {
                    name: name.to_owned(),
                    uid: integer(uid),
                    shell: shell.to_owned(),
                })
            })
            .collect()
    }

    fn updates_read_at(&self) -> Option<Timestamp> {
        let seconds = self.lines("updates_read_at").next()?.trim().parse().ok()?;

        Timestamp::from_second(seconds).ok()
    }

    fn updates_stamp(&self) -> Option<String> {
        let stamp = self.lines("updates_stamp").next()?.trim();

        (stamp.len() <= 40 && stamp.starts_with(|first: char| first.is_ascii_digit())).then(|| stamp.to_owned())
    }

    /// Pending package updates, security fixes first. None when no known package manager answered.
    fn updates(&self) -> Option<Vec<AvailableUpdate>> {
        let mut updates = Vec::new();
        let is_known = ["updates_apt", "updates_dnf", "updates_apk"]
            .iter()
            .any(|section| self.sections.contains_key(*section));

        if !is_known {
            return None;
        }

        for columns in self.lines("updates_apt").filter_map(|line| APT_UPDATE.captures(line)) {
            updates.push(AvailableUpdate {
                name: columns[1].to_owned(),
                current: columns.get(2).map_or("", |version| version.as_str()).to_owned(),
                available: columns[3].to_owned(),
                security: columns[4].to_lowercase().contains("security"),
            });
        }

        for line in unwrapped(
            self.lines("updates_dnf")
                .take_while(|line| !line.starts_with("Obsoleting")),
        ) {
            if let Some(columns) = DNF_UPDATE.captures(&line) {
                updates.push(AvailableUpdate {
                    name: columns[1].to_owned(),
                    current: String::new(),
                    available: columns[2].to_owned(),
                    security: false,
                });
            }
        }

        for columns in self
            .lines("updates_apk")
            .filter_map(|line| APK_UPDATE.captures(line.trim()))
        {
            updates.push(AvailableUpdate {
                name: columns[1].to_owned(),
                current: columns[2].to_owned(),
                available: columns[3].to_owned(),
                security: false,
            });
        }

        updates.sort_by(|a, b| (Reverse(a.security), &a.name).cmp(&(Reverse(b.security), &b.name)));

        Some(updates)
    }

    fn cores(&self) -> i64 {
        self.pairs("facts")
            .get("cores")
            .map_or(1, |cores| integer(cores))
            .max(1)
    }

    fn is_set(&self, fact: &str) -> bool {
        self.pairs("facts").get(fact) == Some(&"1")
    }

    fn uptime(&self, moment: Moment) -> Option<f64> {
        self.text(moment.section("uptime_first", "uptime_last"))
            .split_whitespace()
            .next()
            .and_then(decimal)
    }

    /// Read a value of /proc/meminfo, in bytes.
    fn memory(&self, name: &str) -> Option<f64> {
        self.text("meminfo")
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .and_then(|value| decimal(value.split_whitespace().next()?))
            .map(|kilobytes| kilobytes * 1024.0)
    }

    /// Read a total of the last /proc/stat.
    fn stat(&self, name: &str) -> Option<f64> {
        self.text("stat_last")
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .and_then(|value| decimal(value.trim()))
    }

    /// Read a counter of /proc/net/snmp: a line of names, then a line of values.
    fn tcp(&self, moment: Moment, name: &str) -> Option<i64> {
        let rows: Vec<Vec<_>> = self
            .lines(moment.section("snmp_first", "snmp_last"))
            .map(|line| line.split_whitespace().collect())
            .collect();

        let [names, values] = &rows[..] else {
            return None;
        };

        if names.len() != values.len() {
            return None;
        }

        names
            .iter()
            .position(|candidate| *candidate == name)
            .and_then(|position| values.get(position))
            .map(|value| integer(value))
    }

    fn text(&self, section: &str) -> &str {
        self.sections.get(section).map_or("", String::as_str)
    }

    /// The lines of a section that hold something.
    fn lines(&self, section: &str) -> impl Iterator<Item = &str> {
        self.text(section).lines().filter(|line| !line.trim().is_empty())
    }

    /// Read the "key=value" lines of a section.
    fn pairs(&self, section: &str) -> BTreeMap<&str, &str> {
        self.lines(section)
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.trim(), value.trim()))
            .collect()
    }
}

impl Moment {
    fn section(self, first: &'static str, last: &'static str) -> &'static str {
        match self {
            Self::First => first,
            Self::Last => last,
        }
    }
}

fn section_name(line: &str) -> Option<&str> {
    line.strip_prefix("@@").filter(|name| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    })
}

/// What happened per second between two readings of the counters.
fn read_rates(before: &Counters, after: &Counters, add: &mut impl FnMut(&str, Option<f64>)) {
    let seconds = after.uptime - before.uptime;

    if seconds <= 0.0 {
        return;
    }

    // A counter that went backwards started over: nothing can be said about it this time.
    let per_second = |from: Option<i64>, to: Option<i64>| {
        let (from, to) = (from?, to?);

        (to >= from).then(|| to.saturating_sub(from) as f64 / seconds)
    };

    read_processor_use(before, after, add);
    add(
        "system.context_switches",
        per_second(Some(before.switches), Some(after.switches)),
    );
    add("process.forks", per_second(Some(before.forks), Some(after.forks)));
    add("tcp.retransmits", per_second(before.retransmits, after.retransmits));

    for (disk, now, then) in in_both(&after.disks, &before.disks) {
        let rate = |column: usize| per_second(then.get(column).copied(), now.get(column).copied());

        add(&format!("io.reads[{disk}]"), rate(0));
        add(
            &format!("io.read[{disk}]"),
            rate(1).map(|sectors| (sectors * SECTOR_BYTES).round()),
        );
        add(&format!("io.writes[{disk}]"), rate(2));
        add(
            &format!("io.write[{disk}]"),
            rate(3).map(|sectors| (sectors * SECTOR_BYTES).round()),
        );
        add(
            &format!("io.busy[{disk}]"),
            rate(4).map(|milliseconds| (milliseconds / 10.0).min(100.0)),
        );
    }

    for (interface, now, then) in in_both(&after.interfaces, &before.interfaces) {
        let rate = |column: usize| per_second(then.get(column).copied(), now.get(column).copied());
        let both_ways = |received: usize, sent: usize| Some(rate(received)? + rate(sent)?);

        add(&format!("net.in[{interface}]"), rate(0).map(f64::round));
        add(&format!("net.out[{interface}]"), rate(3).map(f64::round));
        add(&format!("net.errors[{interface}]"), both_ways(1, 4));
        add(&format!("net.drops[{interface}]"), both_ways(2, 5));
    }
}

/// How the processor spent its time, in percent of what it could have done.
fn read_processor_use(before: &Counters, after: &Counters, add: &mut impl FnMut(&str, Option<f64>)) {
    for (name, now, then) in in_both(&after.cpu, &before.cpu) {
        let spent: [f64; CPU_MODES] = std::array::from_fn(|mode| {
            let (from, to) = (then.get(mode).copied(), now.get(mode).copied());

            to.unwrap_or(0).saturating_sub(from.unwrap_or(0)).max(0) as f64
        });
        let total: f64 = spent.iter().sum();

        if total == 0.0 {
            continue;
        }

        let [user, nice, system, idle, iowait, irq, softirq, steal] = spent.map(|time| time / total * 100.0);
        let usage = 100.0 - idle - iowait;

        if let Some(core) = name.strip_prefix("cpu").filter(|core| !core.is_empty()) {
            add(&format!("cpu.core[{core}]"), Some(usage));

            continue;
        }

        add("cpu.usage", Some(usage));
        add("cpu.user", Some(user + nice));
        add("cpu.system", Some(system + irq + softirq));
        add("cpu.iowait", Some(iowait));
        add("cpu.steal", Some(steal));
    }
}

/// The counters that were there both times: name, now and then.
fn in_both<'a>(
    after: &'a BTreeMap<String, Vec<i64>>,
    before: &'a BTreeMap<String, Vec<i64>>,
) -> impl Iterator<Item = (&'a str, &'a [i64], &'a [i64])> {
    after
        .iter()
        .filter_map(|(name, now)| Some((name.as_str(), now.as_slice(), before.get(name)?.as_slice())))
}

fn open_port(protocol: &str, local: &str, process: String) -> Option<OpenPort> {
    let (address, port) = local.rsplit_once(':')?;

    Some(OpenPort {
        protocol: protocol.to_owned(),
        address: address.replace(['[', ']'], ""),
        port: port.parse::<u16>().ok()?.into(),
        process,
    })
}

/// yum breaks its lines after a long package name.
fn unwrapped<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut unwrapped = Vec::new();
    let mut start = String::new();

    for line in lines {
        let line = format!("{start} {}", line.trim()).trim().to_owned();

        if line.contains(char::is_whitespace) {
            unwrapped.push(line);
            start.clear();
        } else {
            start = line;
        }
    }

    unwrapped
}

/// Read "23.5MiB" or "1.2GB" as bytes.
fn bytes(size: &str) -> f64 {
    let Some(columns) = SIZE.captures(size) else {
        return 0.0;
    };
    let power = match columns[2].to_ascii_uppercase().as_str() {
        "K" => 1,
        "M" => 2,
        "G" => 3,
        "T" => 4,
        _ => 0,
    };
    let unit: f64 = if columns[3].is_empty() { 1000.0 } else { 1024.0 };

    decimal(&columns[1])
        .map(|amount| (amount * unit.powi(power)).round())
        .filter(|bytes| bytes.is_finite())
        .unwrap_or(0.0)
}

fn percent(part: f64, whole: f64) -> Option<f64> {
    (whole > 0.0).then_some(part / whole * 100.0)
}

/// Read a number, unless it is not one or is too large to be counted with.
fn decimal(text: &str) -> Option<f64> {
    text.parse().ok().filter(|number: &f64| number.is_finite())
}

/// Read the whole number at the start of a text, zero when there is none. What does not fit is
/// brought back to the largest number: the kernel counts further than an i64.
fn integer(text: &str) -> i64 {
    let text = text.trim();
    let (sign, digits) = text.strip_prefix('-').map_or((1, text), |digits| (-1, digits));

    digits
        .chars()
        .map_while(|character| character.to_digit(10))
        .fold(0_i64, |number, digit| {
            number.saturating_mul(10).saturating_add(i64::from(digit))
        })
        * sign
}

fn rounded(value: f64) -> f64 {
    let rounded = (value * 100.0).round() / 100.0;

    if rounded.is_finite() { rounded } else { value }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROBE: &str = include_str!("../../tests/fixtures/probe-output.txt");
    const EXTRAS: &str = include_str!("../../tests/fixtures/extras-output.txt");
    const INVENTORY: &str = include_str!("../../tests/fixtures/inventory-output.txt");

    /// The time the fixture was taken at, according to the server.
    const SERVER_TIME: i64 = 1_767_225_600;

    fn readings() -> Readings {
        ProbeReport::parse(PROBE).readings(None, SERVER_TIME + 5)
    }

    fn assert_reads(expected: &[(&str, f64)]) {
        let readings = readings();

        for (key, value) in expected {
            assert_eq!(readings.get(*key), Some(value), "{key}");
        }
    }

    fn keys_starting_with<'a>(readings: &'a Readings, prefix: &str) -> Vec<&'a str> {
        readings
            .keys()
            .map(String::as_str)
            .filter(|key| key.starts_with(prefix))
            .collect()
    }

    fn update(name: &str, current: &str, available: &str, security: bool) -> AvailableUpdate {
        AvailableUpdate {
            name: name.to_owned(),
            current: current.to_owned(),
            available: available.to_owned(),
            security,
        }
    }

    #[test]
    fn reads_what_the_server_is() {
        assert_eq!(
            ProbeReport::parse(PROBE).facts(),
            ServerInfo {
                hostname: "web-prod-1".into(),
                os: "Ubuntu 24.04.1 LTS".into(),
                kernel: "6.8.0-45-generic".into(),
                arch: "x86_64".into(),
                cores: 4,
                ip: "10.0.0.5".into(),
                has_docker: true,
                has_systemd: true,
                failed_units: vec!["nginx.service".into()],
            }
        );
    }

    #[test]
    fn reads_the_state_of_the_system() {
        assert_reads(&[
            ("up", 1.0),
            ("cpu.usage", 37.0),
            ("cpu.user", 25.0),
            ("cpu.system", 12.0),
            ("cpu.iowait", 3.0),
            ("load.1", 0.42),
            ("load.per_core", 0.09),
            ("process.total", 512.0),
            ("process.running", 3.0),
            ("process.zombies", 2.0),
            ("process.forks", 4.0),
            ("system.context_switches", 3000.0),
            ("system.uptime", 1_036_801.0),
            ("system.open_files", 2048.0),
            ("system.temperature", 47.5),
            ("system.clock_offset", -5.0),
            ("system.reboot_required", 1.0),
            ("services.failed", 1.0),
            ("pressure.cpu", 2.25),
            ("pressure.io", 0.4),
            ("tcp.established", 42.0),
            ("tcp.time_wait", 17.0),
            ("tcp.retransmits", 3.0),
        ]);
    }

    #[test]
    fn reads_memory_disks_and_network() {
        assert_reads(&[
            ("memory.total", 8_192_000_000.0),
            ("memory.used", 2_048_000_000.0),
            ("memory.used_percent", 25.0),
            ("memory.cached", 4_608_000_000.0),
            ("swap.used_percent", 25.0),
            ("disk.total[/]", 81_920_000_000.0),
            ("disk.used_percent[/]", 25.0),
            ("disk.inodes_percent[/]", 12.0),
            ("disk.used_percent[/mnt/mes donnees]", 90.0),
            ("io.read[nvme0n1]", 1_024_000.0),
            ("io.write[nvme0n1]", 4_096_000.0),
            ("io.reads[nvme0n1]", 50.0),
            ("io.busy[nvme0n1]", 25.0),
            ("net.in[eth0]", 125_000.0),
            ("net.out[eth0]", 50_000.0),
            ("net.drops[eth0]", 2.0),
        ]);
    }

    #[test]
    fn leaves_out_virtual_filesystems_partitions_and_container_interfaces() {
        let readings = readings();

        assert_eq!(
            keys_starting_with(&readings, "disk.total"),
            ["disk.total[/]", "disk.total[/mnt/mes donnees]"]
        );
        assert_eq!(keys_starting_with(&readings, "io.busy"), ["io.busy[nvme0n1]"]);
        assert_eq!(keys_starting_with(&readings, "net.in"), ["net.in[eth0]"]);
    }

    #[test]
    fn compares_with_earlier_counters_rather_than_with_the_first_reading() {
        let report = ProbeReport::parse(PROBE);
        let mut a_minute_earlier = report.counters_at(Moment::First).unwrap();
        a_minute_earlier.uptime -= 59.0;

        for read_at in [0, SERVER_TIME - 60] {
            a_minute_earlier.read_at = read_at;

            assert_eq!(
                report.readings(Some(&a_minute_earlier), SERVER_TIME)["net.in[eth0]"],
                2083.0
            );
        }
    }

    #[test]
    fn gives_no_rate_after_a_restart_reset_the_counters() {
        let report = ProbeReport::parse(PROBE);
        let before_the_restart = Counters {
            uptime: 1_041_801.0,
            ..report.counters().unwrap()
        };
        // Read five minutes ago just after a start, then the server restarted: its uptime grew all the same.
        let of_an_earlier_start = Counters {
            read_at: SERVER_TIME - 300,
            uptime: 100.0,
            ..report.counters_at(Moment::First).unwrap()
        };

        for baseline in [before_the_restart, of_an_earlier_start] {
            let readings = report.readings(Some(&baseline), SERVER_TIME);

            assert_eq!(readings.get("cpu.usage"), None);
            assert_eq!(readings.get("net.in[eth0]"), None);
            assert_eq!(readings["memory.used_percent"], 25.0);
        }
    }

    #[test]
    fn a_counter_that_went_backwards_has_no_rate() {
        let output = PROBE.replacen("eth0: 1000000", "eth0: 9000000", 1);
        let readings = ProbeReport::parse(&output).readings(None, SERVER_TIME);

        assert_eq!(readings.get("net.in[eth0]"), None);
        assert_eq!(readings["net.out[eth0]"], 50_000.0);
    }

    #[test]
    fn a_zfs_pool_is_one_disk_that_also_counts_the_virtual_machines() {
        let report = ProbeReport::parse(
            "@@disks
Filesystem Type 1024-blocks Used Available Capacity Mounted on
rpool/ROOT/pve-1 zfs 1010000 10000 1000000 1% /
rpool/data zfs 1000128 128 1000000 1% /rpool/data
rpool/data/subvol-100-disk-0 zfs 8000 6000 2000 75% /rpool/data/subvol-100-disk-0
/dev/sda1 ext4 1000 500 500 50% /mnt/usb

@@zfs_pools
rpool\t3072000000\t1024000000
tank\t900\t100
",
        );
        let readings = report.readings(None, SERVER_TIME);

        assert_eq!(
            keys_starting_with(&readings, "disk.used_percent"),
            [
                "disk.used_percent[/]",
                "disk.used_percent[/mnt/usb]",
                "disk.used_percent[/rpool/data/subvol-100-disk-0]",
                "disk.used_percent[tank]",
            ]
        );
        assert_eq!(readings["disk.used_percent[/]"], 75.0);
        assert_eq!(readings["disk.total[/]"], 4_096_000_000.0);
        assert_eq!(readings["disk.used_percent[/rpool/data/subvol-100-disk-0]"], 75.0);
        assert_eq!(readings["disk.used_percent[tank]"], 90.0);
    }

    #[test]
    fn reads_filesystems_when_df_does_not_print_their_type() {
        let report = ProbeReport::parse(
            "@@disks
Filesystem 1024-blocks Used Available Capacity Mounted on
tmpfs 1000 0 1000 0% /tmp
/dev/sda1 1000 500 400 56% /
",
        );
        let readings = report.readings(None, SERVER_TIME);

        assert_eq!(keys_starting_with(&readings, "disk.total"), ["disk.total[/]"]);
        assert_eq!(readings["disk.used_percent[/]"], 55.56);
    }

    #[test]
    fn refuses_an_output_that_does_not_come_from_linux() {
        for output in ["", "sh: base64: not found\n", "@@meminfo\nMemTotal: 8000000 kB\n"] {
            let error = ProbeReport::parse(output).ensure_linux().unwrap_err();

            assert_eq!(
                error.to_string(),
                "Le serveur n'a pas renvoyé les métriques attendues (Linux requis)."
            );
        }
    }

    #[test]
    fn counts_containers_and_reads_their_usage() {
        let expected: Readings = [
            ("docker.running", 2.0),
            ("docker.stopped", 2.0),
            ("docker.unhealthy", 2.0),
            ("docker.cpu[web]", 12.5),
            ("docker.memory[web]", 268_435_456.0),
            ("docker.cpu[worker]", 0.31),
            ("docker.memory[worker]", 1_200_000_000.0),
        ]
        .map(|(key, value)| (key.to_owned(), value))
        .into();

        assert_eq!(ProbeReport::parse(EXTRAS).container_readings(), expected);
        assert_eq!(
            ProbeReport::parse("@@containers\n").container_readings(),
            Readings::new()
        );
    }

    #[test]
    fn reads_the_first_number_a_custom_command_prints() {
        let expected: Readings = [
            ("custom.value[1]".to_owned(), 17.0),
            ("custom.value[2]".to_owned(), -3.5),
        ]
        .into();

        assert_eq!(ProbeReport::parse(EXTRAS).custom_readings(), expected);
    }

    #[test]
    fn reads_the_inventory() {
        let inventory = ProbeReport::parse(INVENTORY).inventory();
        let ports: Vec<_> = inventory
            .ports
            .iter()
            .map(|port| {
                (
                    port.protocol.as_str(),
                    port.address.as_str(),
                    port.port,
                    port.process.as_str(),
                )
            })
            .collect();

        assert_eq!(inventory.hardware["processor"], "AMD EPYC 7763 64-Core Processor");
        assert_eq!(
            inventory.disks,
            [BlockDevice {
                name: "nvme0n1".into(),
                size: 85_899_345_920,
                model: "Samsung SSD 980".into()
            }]
        );
        assert_eq!(
            inventory.addresses,
            [NetworkAddress {
                interface: "eth0".into(),
                address: "203.0.113.10/24".into()
            }]
        );
        assert_eq!(inventory.accounts.len(), 2);
        assert_eq!(
            (inventory.accounts[1].name.as_str(), inventory.accounts[1].uid),
            ("deploy", 1000)
        );
        assert_eq!(
            ports,
            [
                ("tcp", "::", 22, "sshd"),
                ("udp", "0.0.0.0", 68, ""),
                ("tcp", "0.0.0.0", 443, "nginx"),
                ("tcp", "127.0.0.1", 5432, "postgres"),
            ]
        );
    }

    #[test]
    fn reads_the_ports_of_a_server_that_only_has_netstat() {
        let report = ProbeReport::parse(
            "@@ports_netstat
Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      12/nginx: master pro
tcp        0      0 :::22                   :::*                    LISTEN      -
udp        0      0 127.0.0.1:323           0.0.0.0:*                           7/chronyd
",
        );
        let ports: Vec<_> = report
            .ports()
            .into_iter()
            .map(|port| (port.protocol, port.address, port.port, port.process))
            .collect();

        assert_eq!(
            ports,
            [
                ("tcp".to_owned(), "::".to_owned(), 22, String::new()),
                ("tcp".to_owned(), "0.0.0.0".to_owned(), 80, "nginx".to_owned()),
                ("udp".to_owned(), "127.0.0.1".to_owned(), 323, "chronyd".to_owned()),
            ]
        );
    }

    #[test]
    fn lists_apt_updates_with_security_fixes_first() {
        assert_eq!(
            ProbeReport::parse(INVENTORY).inventory().updates.unwrap(),
            [
                update("openssl", "3.0.13-0ubuntu3.3", "3.0.13-0ubuntu3.4", true),
                update("curl", "8.5.0-2ubuntu10.4", "8.5.0-2ubuntu10.5", false),
            ]
        );
    }

    #[test]
    fn lists_dnf_updates_and_ignores_the_packages_they_replace() {
        let report = ProbeReport::parse(
            "@@updates_dnf

kernel-core.x86_64   6.9.4-200.fc40   updates
a-package-with-a-very-long-name.noarch
                     1.2-3.el7        base
Obsoleting Packages
old.noarch  1.0  updates
",
        );

        assert_eq!(
            report.inventory().updates.unwrap(),
            [
                update("a-package-with-a-very-long-name", "", "1.2-3.el7", false),
                update("kernel-core", "", "6.9.4-200.fc40", false),
            ]
        );
    }

    #[test]
    fn lists_apk_updates() {
        let report = ProbeReport::parse("@@updates_apk\nInstalled:   Available:\nbusybox-1.36.1-r28   < 1.36.1-r29\n");

        assert_eq!(
            report.inventory().updates.unwrap(),
            [update("busybox", "1.36.1-r28", "1.36.1-r29", false)]
        );
    }

    #[test]
    fn tells_an_up_to_date_server_from_an_unknown_package_manager() {
        assert_eq!(ProbeReport::parse("@@updates_apt\n").inventory().updates, Some(vec![]));
        assert_eq!(ProbeReport::parse("@@hardware\n").inventory().updates, None);
    }

    /// Every number of the fixtures replaced with something no server should ever print.
    #[test]
    fn survives_absurd_values() {
        let digits = Regex::new("[0-9]+(\\.[0-9]+)?").unwrap();
        let endless = "9".repeat(400);

        for absurd in [
            "",
            "NaN",
            "inf",
            "-1",
            "-",
            "é",
            "18446744073709551615",
            &endless,
            "1e999",
            "=",
        ] {
            for fixture in [PROBE, EXTRAS, INVENTORY] {
                let output = digits.replace_all(fixture, absurd);
                let report = ProbeReport::parse(&output);
                let baseline = report.counters();

                let mut readings = report.readings(baseline.as_ref(), i64::MIN);
                readings.extend(report.readings(None, i64::MAX));
                readings.extend(ProbeReport::parse(fixture).readings(baseline.as_ref(), 0));
                readings.extend(report.container_readings());
                readings.extend(report.custom_readings());
                report.facts();
                report.inventory();

                assert!(
                    readings.values().all(|value| value.is_finite()),
                    "{absurd}: {readings:?}"
                );
            }
        }
    }

    #[test]
    fn survives_lines_cut_anywhere() {
        for fixture in [PROBE, EXTRAS, INVENTORY] {
            for (position, _) in fixture.char_indices().step_by(7) {
                let report = ProbeReport::parse(&fixture[..position]);

                report.readings(None, SERVER_TIME);
                report.readings(report.counters().as_ref(), SERVER_TIME);
                report.container_readings();
                report.custom_readings();
                report.facts();
                report.inventory();
            }
        }
    }

    #[test]
    fn counters_larger_than_the_panel_can_hold_are_brought_back() {
        assert_eq!(integer("18446744073709551615"), i64::MAX);
        assert_eq!(integer("-42 seconds"), -42);
        assert_eq!(integer("many"), 0);
    }
}
