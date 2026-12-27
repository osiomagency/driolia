//! The commands that every role refuses until somebody unticks them, and the ones that a role adds.
//!
//! A pattern is the name of a program, then what must come with it, in any order: `rm`, `rm -r`, `systemctl stop`.
//! `*` stands for anything, and `> /dev/sd*` for what is written there. `services/command_guard.sh` reads them.

/// `name` is kept in the database: it never changes. It is also the pattern, unless there are several.
pub struct Dangerous {
    pub name: &'static str,
    pub description: &'static str,
    patterns: &'static [&'static str],
}

const fn one(name: &'static str, description: &'static str) -> Dangerous {
    many(name, description, &[])
}

const fn many(name: &'static str, description: &'static str, patterns: &'static [&'static str]) -> Dangerous {
    Dangerous {
        name,
        description,
        patterns,
    }
}

/// By theme, in display order.
pub const THEMES: [(&str, &[Dangerous]); 10] = [
    (
        "Effacer des fichiers",
        &[
            one("rm", "Effacer un fichier"),
            many(
                "rm -r",
                "Effacer un dossier et tout son contenu",
                &["rm -r", "rm -R", "rm --recursive"],
            ),
            many("rm -f", "Effacer sans rien demander", &["rm -f", "rm --force"]),
            one("unlink", "Effacer un fichier"),
            one("shred", "Effacer sans retour possible"),
            many("wipe", "Effacer sans retour possible", &["wipe", "srm"]),
            one("truncate", "Vider un fichier"),
            one("find -delete", "Effacer tout ce qui est trouvé"),
            many(
                "rsync --delete",
                "Effacer ce qui manque dans la source",
                &["rsync --delete*", "rsync --del", "rsync --remove-source-files"],
            ),
        ],
    ),
    (
        "Modifier le système",
        &[
            one("mv", "Déplacer ou écraser un fichier"),
            one("cp", "Copier, et parfois écraser un fichier"),
            many("ln", "Remplacer un fichier par un lien", &["ln", "install"]),
            many(
                "wget",
                "Télécharger un fichier sur le serveur",
                &["wget", "curl -o", "curl -O", "curl --output", "curl --remote-name"],
            ),
            one("tee", "Écrire dans un fichier"),
            many(
                "sed -i",
                "Modifier un fichier",
                &["sed -i", "sed -i*", "sed --in-place"],
            ),
            many(
                "> /etc",
                "Écrire dans les dossiers du système",
                &[
                    "> /etc/*",
                    "> /boot/*",
                    "> /usr/*",
                    "> /bin/*",
                    "> /sbin/*",
                    "> /lib*",
                    "> /root/*",
                ],
            ),
            one("crontab", "Changer les tâches planifiées"),
            many(
                "sysctl -w",
                "Changer un réglage du noyau",
                &["sysctl -w", "sysctl *=*", "sysctl --write"],
            ),
            many(
                "modprobe",
                "Charger ou retirer un module du noyau",
                &["modprobe", "insmod", "rmmod"],
            ),
            many(
                "grub-install",
                "Changer le démarrage du serveur",
                &[
                    "grub-install",
                    "grub2-install",
                    "update-grub",
                    "grub-mkconfig",
                    "grub2-mkconfig",
                    "efibootmgr",
                ],
            ),
        ],
    ),
    (
        "Disques et partitions",
        &[
            one("dd", "Écrire directement sur un disque"),
            one("mkfs*", "Formater une partition"),
            one("mkswap", "Formater une partition d'échange"),
            one("wipefs", "Effacer la signature d'un disque"),
            one("blkdiscard", "Vider un disque"),
            many(
                "fdisk",
                "Changer les partitions",
                &["fdisk", "sfdisk", "cfdisk", "gdisk", "sgdisk"],
            ),
            one("parted", "Changer les partitions"),
            many(
                "lvremove",
                "Supprimer un volume LVM",
                &["lvremove", "vgremove", "pvremove", "lvreduce", "lvm"],
            ),
            one("mdadm", "Changer une grappe RAID"),
            one("cryptsetup", "Changer un disque chiffré"),
            many(
                "zpool destroy",
                "Supprimer un pool ZFS",
                &["zpool destroy", "zpool labelclear"],
            ),
            many(
                "zfs destroy",
                "Supprimer des données ZFS",
                &["zfs destroy", "zfs rollback"],
            ),
            many("mount", "Monter ou démonter un disque", &["mount *", "umount"]),
            many("swapoff", "Couper la mémoire d'échange", &["swapoff"]),
            many(
                "> /dev/sda",
                "Écrire directement sur un disque",
                &[
                    "> /dev/sd*",
                    "> /dev/vd*",
                    "> /dev/xvd*",
                    "> /dev/nvme*",
                    "> /dev/mapper/*",
                    "> /dev/md*",
                ],
            ),
        ],
    ),
    (
        "Arrêter le serveur",
        &[
            one("shutdown", "Éteindre ou redémarrer"),
            one("reboot", "Redémarrer"),
            one("poweroff", "Éteindre"),
            one("halt", "Arrêter"),
            many("init", "Changer l'état du système", &["init", "telinit"]),
            one("kexec", "Démarrer un autre noyau"),
            many(
                "systemctl reboot",
                "Éteindre, redémarrer ou mettre en veille",
                &[
                    "systemctl reboot",
                    "systemctl poweroff",
                    "systemctl halt",
                    "systemctl kexec",
                    "systemctl soft-reboot",
                    "systemctl suspend",
                    "systemctl hibernate",
                    "systemctl rescue",
                    "systemctl emergency",
                    "systemctl isolate",
                ],
            ),
        ],
    ),
    (
        "Services et programmes",
        &[
            many(
                "systemctl stop",
                "Arrêter un service",
                &["systemctl stop", "systemctl kill", "service stop"],
            ),
            many(
                "systemctl restart",
                "Redémarrer un service",
                &["systemctl restart", "systemctl try-restart", "service restart"],
            ),
            many(
                "systemctl disable",
                "Empêcher un service de démarrer",
                &[
                    "systemctl disable",
                    "systemctl mask",
                    "systemctl edit",
                    "systemctl set-property",
                ],
            ),
            many("kill", "Arrêter un programme", &["kill", "killall", "pkill", "skill"]),
            many(
                "apt remove",
                "Désinstaller un paquet",
                &[
                    "apt remove",
                    "apt purge",
                    "apt autoremove",
                    "apt-get remove",
                    "apt-get purge",
                    "apt-get autoremove",
                    "aptitude",
                    "dpkg -r",
                    "dpkg --remove",
                    "dpkg -P",
                    "dpkg --purge",
                    "dnf remove",
                    "dnf erase",
                    "dnf autoremove",
                    "yum remove",
                    "yum erase",
                    "rpm -e",
                    "rpm --erase",
                    "apk del",
                    "pacman -R",
                    "zypper remove",
                    "snap remove",
                ],
            ),
            many(
                "apt install",
                "Installer un paquet",
                &[
                    "apt install",
                    "apt upgrade",
                    "apt full-upgrade",
                    "apt-get install",
                    "apt-get upgrade",
                    "apt-get dist-upgrade",
                    "dpkg -i",
                    "dpkg --install",
                    "dnf install",
                    "dnf upgrade",
                    "yum install",
                    "yum update",
                    "rpm -ivh",
                    "rpm --install",
                    "rpm -U",
                    "apk add",
                    "pacman -S",
                    "zypper install",
                    "snap install",
                ],
            ),
        ],
    ),
    (
        "Docker",
        &[
            many(
                "docker rm",
                "Supprimer un conteneur",
                &["docker rm", "docker container rm", "podman rm"],
            ),
            many(
                "docker rmi",
                "Supprimer une image",
                &["docker rmi", "docker image rm", "podman rmi"],
            ),
            many(
                "docker prune",
                "Supprimer tout ce qui ne sert pas",
                &["docker prune", "podman prune"],
            ),
            many(
                "docker volume rm",
                "Supprimer un volume et ses données",
                &["docker volume rm", "podman volume rm"],
            ),
            many(
                "docker compose down",
                "Arrêter et supprimer une application",
                &[
                    "docker compose down",
                    "docker compose rm",
                    "docker-compose down",
                    "docker-compose rm",
                ],
            ),
            many(
                "docker stop",
                "Arrêter un conteneur",
                &[
                    "docker stop",
                    "docker kill",
                    "docker compose stop",
                    "docker-compose stop",
                    "podman stop",
                    "podman kill",
                ],
            ),
            many(
                "docker run",
                "Créer un conteneur, qui peut ouvrir tout le serveur",
                &[
                    "docker run",
                    "docker create",
                    "docker compose up",
                    "docker-compose up",
                    "podman run",
                ],
            ),
            many(
                "docker exec",
                "Lancer une commande dans un conteneur",
                &[
                    "docker exec",
                    "docker compose exec",
                    "docker-compose exec",
                    "podman exec",
                ],
            ),
        ],
    ),
    (
        "Comptes et droits",
        &[
            many("passwd", "Changer un mot de passe", &["passwd", "chpasswd"]),
            many(
                "useradd",
                "Créer un compte",
                &["useradd", "adduser", "groupadd", "addgroup"],
            ),
            many(
                "userdel",
                "Supprimer un compte",
                &["userdel", "deluser", "groupdel", "delgroup"],
            ),
            many(
                "usermod",
                "Changer un compte",
                &["usermod", "gpasswd", "groupmod", "chsh"],
            ),
            many("visudo", "Changer qui peut devenir root", &["visudo", "vipw", "vigr"]),
            one("chmod", "Changer les droits d'un fichier"),
            many("chown", "Changer le propriétaire d'un fichier", &["chown", "chgrp"]),
            many(
                "chattr",
                "Verrouiller ou déverrouiller un fichier",
                &["chattr", "setfacl", "setcap"],
            ),
            many(
                "ssh-keygen",
                "Créer ou installer une clé SSH",
                &["ssh-keygen", "ssh-copy-id"],
            ),
        ],
    ),
    (
        "Réseau et pare-feu",
        &[
            many(
                "iptables",
                "Changer le pare-feu",
                &[
                    "iptables",
                    "ip6tables",
                    "iptables-restore",
                    "ip6tables-restore",
                    "ipset",
                ],
            ),
            one("nft", "Changer le pare-feu"),
            one("ufw", "Changer le pare-feu"),
            one("firewall-cmd", "Changer le pare-feu"),
            many(
                "ip link set",
                "Couper une carte réseau ou une route",
                &["ip set", "ip del", "ip delete", "ip flush", "ip add", "ip replace"],
            ),
            many(
                "ifdown",
                "Couper une carte réseau",
                &["ifdown", "ifconfig", "nmcli", "netplan"],
            ),
        ],
    ),
    (
        "Bases de données",
        &[
            many(
                "mysql",
                "Ouvrir MySQL ou MariaDB, et pouvoir tout y effacer",
                &["mysql", "mariadb", "mysqladmin", "mariadb-admin"],
            ),
            one("psql", "Ouvrir PostgreSQL, et pouvoir tout y effacer"),
            many(
                "dropdb",
                "Supprimer une base PostgreSQL",
                &["dropdb", "dropuser", "pg_dropcluster"],
            ),
            many(
                "mongosh",
                "Ouvrir MongoDB, et pouvoir tout y effacer",
                &["mongosh", "mongo"],
            ),
            many(
                "redis-cli",
                "Ouvrir Redis, et pouvoir tout y effacer",
                &["redis-cli", "valkey-cli"],
            ),
            one("sqlite3", "Ouvrir une base SQLite, et pouvoir tout y effacer"),
        ],
    ),
    (
        "Contourner cette liste",
        &[
            many(
                "sh",
                "Ouvrir un autre shell ou lancer un script, sans contrôle",
                &[
                    "sh", "bash", "dash", "zsh", "ksh", "ash", "fish", "csh", "tcsh", "rbash", "busybox",
                ],
            ),
            many(
                "sudo -i",
                "Ouvrir un shell root, sans contrôle",
                &[
                    "sudo -i",
                    "sudo -s",
                    "sudo --login",
                    "sudo --shell",
                    "sudoedit",
                    "sudo -e",
                    "doas -s",
                ],
            ),
            many("su", "Devenir un autre compte", &["su", "runuser", "machinectl"]),
            many(
                "python",
                "Lancer du code qui n'est pas contrôlé",
                &[
                    "python*", "perl*", "ruby*", "node", "nodejs", "php*", "lua*", "gdb", "expect", "gcc", "cc",
                ],
            ),
            many(
                "vim",
                "Éditeurs qui modifient les fichiers et ouvrent un shell",
                &[
                    "vi", "vim*", "nvim", "view", "nano", "emacs*", "ed", "ex", "mcedit", "mc",
                ],
            ),
            many(
                "tmux",
                "Ouvrir un terminal dans le terminal, sans contrôle",
                &["tmux", "screen", "script", "zellij"],
            ),
            many(
                "ssh",
                "Se connecter à un autre serveur",
                &["ssh", "scp", "sftp", "telnet"],
            ),
            many("nc", "Ouvrir une porte dérobée", &["nc", "ncat", "netcat", "socat"]),
            many(
                "at",
                "Lancer une commande plus tard, sans contrôle",
                &["at", "batch", "systemd-run"],
            ),
            many(
                "chroot",
                "Sortir de l'environnement contrôlé",
                &["chroot", "nsenter", "unshare", "setpriv"],
            ),
        ],
    ),
];

impl Dangerous {
    pub fn all() -> impl Iterator<Item = &'static Self> {
        THEMES.into_iter().flat_map(|(_, commands)| commands)
    }

    pub fn patterns(&self) -> impl Iterator<Item = &'static str> {
        let alone = self.patterns.is_empty().then_some(self.name);

        alone.into_iter().chain(self.patterns.iter().copied())
    }
}

/// The most a role can add to the list.
pub const MAX_ADDED: usize = 100;
const MAX_LENGTH: usize = 80;

/// Reads one pattern per line, or says which one cannot be read.
pub fn parse_added(text: &str) -> Result<Vec<String>, String> {
    let mut patterns: Vec<String> = Vec::new();

    for line in text.lines() {
        let pattern = line.split_whitespace().collect::<Vec<_>>().join(" ");

        if pattern.is_empty() || patterns.contains(&pattern) {
            continue;
        }

        let is_known = |character: char| character.is_ascii_alphanumeric() || " _./*=>+:,@%-".contains(character);
        let names_something =
            |word: &str| !word.starts_with('-') && word.chars().any(|character| character.is_ascii_alphanumeric());
        let program = pattern.strip_prefix('>').unwrap_or(&pattern).trim_start();

        if pattern.len() > MAX_LENGTH || !pattern.chars().all(is_known) {
            return Err(format!(
                "« {} » ne peut pas être lu. Mets une commande par ligne, sans guillemets ni « | ».",
                pattern.chars().take(MAX_LENGTH).collect::<String>()
            ));
        }
        if !names_something(program.split(' ').next().unwrap_or_default()) {
            return Err(format!("« {pattern} » n'est pas une commande : commence par son nom."));
        }

        patterns.push(pattern);
    }

    if patterns.len() > MAX_ADDED {
        return Err(format!("Un rôle ne peut pas ajouter plus de {MAX_ADDED} commandes."));
    }

    Ok(patterns)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn the_list_can_be_read_like_what_a_role_adds() {
        let mut names = HashSet::new();

        for command in Dangerous::all() {
            assert!(names.insert(command.name), "{} is there twice", command.name);

            for pattern in command.patterns() {
                assert_eq!(parse_added(pattern), Ok(vec![pattern.to_owned()]));
            }
        }
    }

    #[test]
    fn what_a_role_adds_is_one_command_per_line() {
        assert_eq!(
            parse_added("  wp   db reset\n\nwp db reset\nmkfs*\n> /srv/*\r\n"),
            Ok(vec![
                "wp db reset".to_owned(),
                "mkfs*".to_owned(),
                "> /srv/*".to_owned()
            ])
        );

        for text in ["*", "-rf", "> *", "rm 'a'", "ls | rm", "a$(b)", &"a".repeat(81)] {
            assert!(parse_added(text).is_err(), "{text}");
        }
    }
}
