//! The addresses that fail2ban keeps out of SSH, and fail2ban itself.

use std::net::IpAddr;

use super::report::{Fail2ban, Fail2banState, Report, canonical};
use crate::models::{Connection, Server, User};
use crate::services::guarded_change::{self, GuardedChange};
use crate::services::{server_commander, server_inventory};
use crate::support::posix;

/// Read after the `defaults-debian.conf` of the package, and before the `jail.local` of the owner of the server.
const JAIL: &str = "/etc/fail2ban/jail.d/driolia.conf";

/// Holds no single quote: it is passed to `sh -c` between single quotes. What apt says goes to a file, so that
/// losing the connection does not stop it halfway.
const INSTALL: &str = r#"
log=$(mktemp) || exit 1
export DEBIAN_FRONTEND=noninteractive
{
    apt-get -o DPkg::Lock::Timeout=120 update
    apt-get -y -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install PACKAGES
} >"$log" 2>&1 </dev/null
code=$?
[ "$code" -eq 0 ] || tail -n 4 "$log"
rm -f "$log"
exit "$code"
"#;

/// What is asked before blocking an address by hand. The errors are sentences for the person who typed it.
pub fn parse_address(typed: &str, report_panel: Option<IpAddr>, visitor: IpAddr) -> Result<IpAddr, String> {
    let typed = typed.trim();

    if typed.is_empty() {
        return Err("Indique une adresse IP.".to_owned());
    }

    if typed.contains('/') {
        return Err("Fail2ban bloque une adresse à la fois. Pour toute une plage, passe par le pare-feu.".to_owned());
    }

    let address = typed
        .parse()
        .map(canonical)
        .map_err(|_| "Ce n'est pas une adresse IP, comme 203.0.113.4 ou 2001:db8::4.".to_owned())?;

    if report_panel.map(canonical) == Some(address) {
        return Err("C'est l'adresse du panel : la bloquer le couperait de ce serveur.".to_owned());
    }

    if canonical(visitor) == address {
        return Err("C'est ton adresse actuelle : tu ne pourrais plus entrer toi-même.".to_owned());
    }

    if address.is_loopback() || address.is_unspecified() || address.is_multicast() {
        return Err("Cette adresse ne désigne aucune machine à bloquer.".to_owned());
    }

    Ok(address)
}

/// Block an address. The server lifts the ban by itself if the panel cannot come back.
pub async fn ban(server: &Server, user: &User, address: IpAddr) -> laravel::Result<Result<(), String>> {
    let quoted = posix::quote(&address.to_string());
    let change = GuardedChange {
        label: format!("Bloquer l'adresse {address} sur SSH"),
        save: "fail2ban-client ping >/dev/null".to_owned(),
        apply: format!(
            r#"said=$(fail2ban-client set sshd banip {quoted} 2>&1) || {{ echo "fail2ban a refusé : $said"; exit 1; }}
sleep 1"#
        ),
        undo: format!("fail2ban-client set sshd unbanip {quoted}"),
    };

    guarded_change::run(server, user, &change).await
}

pub async fn unban(server: &Server, user: &User, address: IpAddr) -> laravel::Result<Result<(), String>> {
    let command = format!(
        "# Débloquer l'adresse {address} sur SSH\n{}",
        server_commander::privileged(
            server,
            &format!(
                "fail2ban-client set sshd unbanip {}",
                posix::quote(&address.to_string())
            )
        )
    );

    run(server, user, &command).await
}

/// Install what is missing, then make fail2ban watch SSH.
pub async fn set_up(server: &Server, user: &User, report: &Report) -> laravel::Result<Result<(), String>> {
    let packages = report.fail2ban.missing_packages();

    if !packages.is_empty() {
        let detached = if server.connection == Connection::Agent {
            "setsid "
        } else {
            ""
        };
        let install = INSTALL.replace("PACKAGES", &packages.join(" "));
        let command = format!(
            "# Installer {}\n{}",
            packages.join(" et "),
            server_commander::privileged(server, &format!("{detached}sh -c '{install}'"))
        );

        if let Err(reason) = run(server, user, &command).await? {
            return Ok(Err(format!("L'installation a échoué. {reason}")));
        }
    }

    guarded_change::run(server, user, &watch(report)).await
}

async fn run(server: &Server, user: &User, command: &str) -> laravel::Result<Result<(), String>> {
    Ok(match server_commander::run(server, Some(user), command, None).await? {
        Ok(result) if result.is_successful() => Ok(()),
        Ok(result) if result.timed_out => Err("Le serveur a mis trop de temps à répondre.".to_owned()),
        Ok(result) => Err(match server_inventory::reason(&result) {
            reason if reason.is_empty() => "Le serveur a refusé la commande.".to_owned(),
            reason => reason,
        }),
        Err(error) => Err(error.to_string()),
    })
}

impl Fail2ban {
    /// What apt has to install before fail2ban can block anybody.
    pub fn missing_packages(&self) -> Vec<&'static str> {
        let mut packages = Vec::new();

        if self.state == Fail2banState::Missing {
            packages.extend(["fail2ban", "python3-systemd"]);
        }

        if !self.has_firewall_tool {
            packages.push("nftables");
        }

        packages
    }

    /// Whether the panel can make it watch SSH.
    pub fn can_be_set_up(&self) -> bool {
        self.has_systemd && (self.has_apt || self.missing_packages().is_empty())
    }
}

/// Debian names the unit `ssh`, and its processes `sshd-session` since version 13: the filter of fail2ban does
/// not know them all. Its default action needs `nft`, even where only `iptables` is installed.
fn watch(report: &Report) -> GuardedChange {
    let ports: Vec<_> = report.ports().iter().map(u16::to_string).collect();
    let ports = if ports.is_empty() {
        "ssh".to_owned()
    } else {
        ports.join(",")
    };
    // Whoever already had fail2ban may have chosen these.
    let defaults = if report.fail2ban.state == Fail2banState::Missing {
        r"maxretry = 5\nfindtime = 10m\nbantime = 1h\n"
    } else {
        ""
    };
    let panel = report
        .panel_address
        .map(|address| format!(" {address}"))
        .unwrap_or_default();

    GuardedChange {
        label: "Surveiller SSH avec fail2ban".to_owned(),
        save: format!(
            r#"if [ -e {JAIL} ]; then cp -a {JAIL} "$keep/jail"; else : > "$keep/absent"; fi
if systemctl is-active --quiet fail2ban; then : > "$keep/active"; fi"#
        ),
        apply: format!(
            r#"if command -v nft >/dev/null && [ -e /etc/fail2ban/action.d/nftables.conf ]; then
    action=nftables
elif command -v iptables >/dev/null; then
    action=iptables-multiport
else
    echo "Ni nftables ni iptables sur ce serveur : fail2ban ne pourrait rien bloquer."
    exit 1
fi
mkdir -p -m 755 /etc/fail2ban/jail.d
# What this file already says about how long and how many is kept.
settings=$(grep -E '^(maxretry|findtime|bantime) *=' {JAIL} 2>/dev/null) || settings=$(printf '{defaults}')
{{
    printf '%s\n' '# Écrit par le panel.' '[sshd]' 'enabled = true' 'port = {ports}' "banaction = $action"
    if python3 -c 'import systemd.journal' 2>/dev/null; then
        printf '%s\n' 'backend = systemd' 'journalmatch = _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service + _COMM=sshd + _COMM=sshd-session'
    fi
    [ -z "$settings" ] || printf '%s\n' "$settings"
}} > {JAIL}.new
chmod 644 {JAIL}.new
mv -f {JAIL}.new {JAIL}
# fail2ban goes through the last minutes of the journal when it starts. The failures of a neighbour behind the same
# address must not cut the panel off, and the addresses that were already ignored stay so.
ignored=$(fail2ban-client -d 2>/dev/null | sed -n "s/^\['set', 'sshd', 'addignoreip', '\([^']*\)'\]$/\1/p" | tr '\n' ' ')
printf 'ignoreip = %s\n' "127.0.0.1/8 ::1{panel} $ignored" >> {JAIL}
problem=$(fail2ban-client -t 2>&1) || {{ echo "fail2ban refuse cette configuration : $problem"; exit 1; }}
systemctl enable --quiet fail2ban 2>/dev/null
systemctl restart fail2ban || {{ echo "fail2ban n'a pas démarré."; exit 1; }}
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    ! fail2ban-client status sshd >/dev/null 2>&1 || exit 0
    sleep 1
done
echo "fail2ban tourne, mais ne surveille toujours pas SSH. Regarde /etc/fail2ban/jail.local."
exit 1"#
        ),
        undo: format!(
            r#"if [ -e "$keep/absent" ]; then rm -f {JAIL}; else cp -a "$keep/jail" {JAIL}; fi
if [ -e "$keep/active" ]; then systemctl restart fail2ban; else systemctl stop fail2ban; fi"#
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(typed: &str) -> Result<IpAddr, String> {
        parse_address(
            typed,
            Some("198.51.100.7".parse().unwrap()),
            "2001:db8::9".parse().unwrap(),
        )
    }

    #[test]
    fn one_address_is_read_at_a_time() {
        assert_eq!(address(" 203.0.113.4 "), Ok("203.0.113.4".parse().unwrap()));
        assert_eq!(address("2001:DB8::4"), Ok("2001:db8::4".parse().unwrap()));

        for (typed, reason) in [
            ("", "Indique"),
            ("203.0.113.0/24", "une adresse à la fois"),
            ("203.0.113.4; reboot", "pas une adresse IP"),
            ("exemple.fr", "pas une adresse IP"),
            ("198.51.100.7", "l'adresse du panel"),
            ("::ffff:198.51.100.7", "l'adresse du panel"),
            ("2001:db8::9", "ton adresse actuelle"),
            ("127.0.0.1", "aucune machine"),
            ("0.0.0.0", "aucune machine"),
        ] {
            let refusal = address(typed).unwrap_err();
            assert!(refusal.contains(reason), "{typed} gave {refusal}");
        }
    }

    #[test]
    fn the_choices_of_an_existing_fail2ban_are_kept() {
        let mut report = Report {
            panel_address: Some("198.51.100.7".parse().unwrap()),
            ..Report::default()
        };
        assert!(watch(&report).apply.contains("127.0.0.1/8 ::1 198.51.100.7 $ignored"));

        report.fail2ban.state = Fail2banState::Stopped;
        assert!(!watch(&report).apply.contains("bantime = 1h"));
    }
}
