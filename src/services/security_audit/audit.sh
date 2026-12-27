# Reads what the security check of the panel needs, and changes nothing.
#
# It prints sections introduced by "@@name". Every other line starts with a space: what an account of the
# server chose, such as the name of a process or the comment of a key, can then never open a section.
# No password hash is ever printed, only the names of the accounts.
export LC_ALL=C
PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin"
set -f
has() { command -v "$1" >/dev/null 2>&1; }
section() { printf '\n@@%s\n' "$1"; }
kv() { printf ' %s=%s\n' "$1" "$2"; }
# At most this many lines, none of them long.
lines() { tr '\r' ' ' | head -n "$1" | cut -c1-400 | sed 's/^/ /'; }
if timeout 5 true >/dev/null 2>&1; then
    limit() { timeout "$@"; }
else
    limit() { shift; "$@"; }
fi

now=$(date +%s)
section server
kv root "$([ "$(id -u)" = 0 ] && echo 1 || echo 0)"
ID='' VERSION_ID='' NAME='' SUPPORT_END=''
. /etc/os-release 2>/dev/null
kv id "$ID"
kv version "$VERSION_ID"
kv name "$NAME"
kv support_end "$SUPPORT_END"
[ -e /etc/apt/auth.conf.d/90ubuntu-advantage ] && kv ubuntu_pro 1
case $ID in
    debian|raspbian) releases=/usr/share/distro-info/debian.csv ;;
    ubuntu) releases=/usr/share/distro-info/ubuntu.csv ;;
    *) releases='' ;;
esac
if [ -n "$releases" ] && [ -r "$releases" ]; then
    section releases
    awk -F, -v version="$VERSION_ID" 'NR == 1 || $1 == version || $1 == version " LTS"' "$releases" | lines 2
fi

accounts=$(limit 5 getent passwd 2>/dev/null)
[ -n "$accounts" ] || accounts=$(cat /etc/passwd)
accounts=$(printf '%s\n' "$accounts" | head -n 2000)

section roots
printf '%s\n' "$accounts" | awk -F: '$3 ~ /^0+$/ && $1 != "root" { print $1 }' | lines 50

# "empty" has no password at all, "set" has one. The others are locked.
with_password=''
if [ -r /etc/shadow ]; then
    passwords=$(printf '%s\n' "$accounts" | awk -F: '
        FNR == 1 { file++ }
        file == 1 { opens[$1] = $7 !~ /(nologin|false|sync|halt|shutdown)$/; if ($2 != "x" && $2 != "") direct[$1] = 1; if ($2 == "") empty[$1] = 1; next }
        { known[$1] = 1; if ($2 == "") empty[$1] = 1; else if ($2 !~ /^[!*]/) direct[$1] = 1 }
        END { for (name in opens) { if (name in empty) { if (opens[name]) print "empty|" name } else if (name in direct) print "set|" name } }
    ' - /etc/shadow | sort | head -n 200)
    section passwords
    printf '%s\n' "$passwords" | lines 200
    with_password=$(printf '%s\n' "$passwords" | sed -n 's/^[a-z]*|//p' | head -n 20)
fi

has sshd || has dropbear || { section server; kv no_ssh 1; }
sshd=''
has sshd && sshd=$(limit 5 sshd -T 2>/dev/null)
if [ -n "$sshd" ]; then
    settings='^(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|usepam|permitrootlogin|permitemptypasswords|persourcepenalties|authenticationmethods) '
    section sshd
    printf '%s\n' "$sshd" | grep -E "$settings" | lines 20
    # The settings may differ from one account to the other, see "Match" in sshd_config.
    printf 'root\n%s\n' "$with_password" | sort -u | while read -r account; do
        case $account in ''|*[!A-Za-z0-9._-]*) continue ;; esac
        section sshd_account
        kv account "$account"
        limit 5 sshd -T -C "user=$account,host=panel.invalid,addr=203.0.113.1" 2>/dev/null | grep -E "$settings" | lines 20
    done
fi

if [ "$(id -u)" = 0 ]; then
    key_files=$(printf '%s\n' "$sshd" | sed -n 's/^authorizedkeysfile //p')
    [ -n "$key_files" ] || key_files='.ssh/authorized_keys .ssh/authorized_keys2'
    section weak_keys
    printf '%s\n' "$accounts" | while IFS=: read -r name _ _ _ _ home _; do
        case $home in /*) ;; *) continue ;; esac
        for file in $key_files; do
            for _ in 1 2 3; do
                case $file in
                    *%h*) file=${file%%\%h*}$home${file#*%h} ;;
                    *%u*) file=${file%%\%u*}$name${file#*%u} ;;
                esac
            done
            case $file in none) continue ;; /*) ;; *) file=$home/$file ;; esac
            [ -f "$file" ] || continue
            # The size of an RSA key follows from the length of its public half.
            head -c 65536 "$file" | awk -v account="$name" '
                /^[ \t]*#/ { next }
                { for (i = 1; i < NF; i++) if ($i == "ssh-rsa" || $i == "ssh-dss") {
                    key = $(i + 1); padding = gsub(/=/, "", key); bytes = int((length(key) * 3) / 4)
                    bits = $i == "ssh-dss" ? 1024 : int(((bytes - 23) * 8 + 32) / 64) * 64
                    comment = ""; for (j = i + 2; j <= NF; j++) comment = comment " " $j
                    if ($i == "ssh-dss" || bits < 2048) print ($i == "ssh-dss" ? "DSA" : "RSA") "|" bits "|" account "|" substr(comment, 2, 80)
                    next
                } }'
        done
    done | sort -u | lines 50
fi

rights() { [ -e "$1" ] && stat -c '%a|%U|%G|%n' "$1" 2>/dev/null; }
section host_keys
host_keys=$(printf '%s\n' "$sshd" | sed -n 's/^hostkey //p' | head -n 10)
[ -n "$host_keys" ] || host_keys='/etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ed25519_key'
for file in $host_keys; do rights "$file"; done | lines 10
section files
for file in /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow- /etc/passwd /etc/group /etc/sudoers; do rights "$file"; done | lines 10

if [ "$(id -u)" = 0 ]; then
    section sudo
    set +f
    for file in /etc/sudoers /etc/sudoers.d/*; do
        # sudo itself skips these.
        case ${file##*/} in *.*|*'~') continue ;; esac
        [ -f "$file" ] && head -c 65536 "$file" && echo
    done | sed -e ':join' -e '/\\$/{N;s/\\\n/ /;b join' -e '}' | awk '
        /^[ \t]*#/ { next }
        /^[ \t]*Defaults[ \t]+!authenticate/ { print "ALL"; next }
        /NOPASSWD[ \t]*:/ {
            match($0, /NOPASSWD[ \t]*:/); who = $1; commands = substr($0, RSTART + RLENGTH)
            sub(/[ \t,:]PASSWD[ \t]*:.*/, "", commands)
            if (commands ~ /(^|[ \t,:])ALL([ \t,]|$)/ && who != "root") print who
        }' | sort -u | lines 50
    set -f
fi

interface=$(ip -o route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)
section network
kv interface "$interface"
[ -z "$interface" ] || ip -o addr show dev "$interface" scope global 2>/dev/null | awk '{ sub("/.*", "", $4); print "address=" $4 }' | lines 20

section firewalls
if has ufw && [ "$(limit 5 ufw status 2>/dev/null | head -n 1)" = 'Status: active' ]; then kv ufw 1; fi
if has firewall-cmd && [ "$(limit 5 firewall-cmd --state 2>/dev/null)" = running ]; then
    kv firewalld 1
    for zone in $(limit 5 firewall-cmd --get-active-zones 2>/dev/null | sed -n 's/^\([A-Za-z0-9_-]*\).*/\1/p' | head -n 5); do
        section firewalld
        limit 5 firewall-cmd --zone="$zone" --list-all 2>/dev/null | lines 60
    done
fi
for tool in iptables ip6tables; do
    has "$tool" && rules=$(limit 5 "$tool" -S 2>/dev/null) && { section "$tool"; printf '%s\n' "$rules" | lines 2000; }
done
if has nft && rules=$(limit 5 nft list ruleset 2>/dev/null); then section nft; printf '%s\n' "$rules" | lines 2000; fi

if has ss; then
    section ports; limit 5 ss -tulnp 2>/dev/null | grep -v '^udp' | lines 500
elif has netstat; then
    section ports_netstat; limit 5 netstat -tulnp 2>/dev/null | grep -v '^udp' | lines 500
fi
if has docker && published=$(limit 10 docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null); then
    section docker; printf '%s\n' "$published" | lines 200
fi

section guards
if has fail2ban-client; then
    if jails=$(limit 5 fail2ban-client status 2>/dev/null); then
        kv fail2ban "$(printf '%s\n' "$jails" | sed -n 's/.*Jail list:[[:space:]]*//p')"
    else
        kv fail2ban_silent 1
    fi
fi
for unit in crowdsec sshguard; do
    if [ -d /run/systemd/system ] && systemctl is-active --quiet "$unit" 2>/dev/null; then kv "$unit" 1; fi
done

if has apt-get; then
    # A new kernel is a new package: a plain upgrade would not name it.
    if updates=$(limit 40 apt-get -s -o Debug::NoLocking=true --with-new-pkgs upgrade 2>/dev/null); then
        section updates_apt; printf '%s\n' "$updates" | grep '^Inst ' | head -n 1000 | cut -c1-400
    fi
    section apt
    if [ -n "$(find /var/lib/apt/lists -maxdepth 1 -name '*_Packages*' 2>/dev/null | head -n 1)" ]; then
        read_at=$(stat -c %Y /var/lib/apt/lists /var/lib/apt/lists/partial /var/lib/apt/periodic/update-success-stamp 2>/dev/null | sort -n | tail -n 1)
        kv index_age "$((now - read_at))"
    fi
    if [ -x /usr/bin/unattended-upgrade ]; then kv unattended 1; fi
    kv periodic "$(limit 5 apt-config dump 2>/dev/null | sed -n 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";/\1/p')"
    kv enabled "$(limit 5 apt-config dump 2>/dev/null | sed -n 's/^APT::Periodic::Enable "\(.*\)";/\1/p')"
    if [ -d /run/systemd/system ]; then kv timer "$(systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null)"; fi
fi

section reboot
kv apt "$(has apt-get && echo 1 || echo 0)"
if [ -f /var/run/reboot-required ]; then
    kv since "$(stat -c %Y /var/run/reboot-required)"
    sort -u /var/run/reboot-required.pkgs 2>/dev/null | sed 's/^/package=/' | lines 50
fi
kernel=$(uname -r)
kv running "$kernel"
if [ -f "/boot/vmlinuz-$kernel" ]; then ls /boot | sed -n 's/^vmlinuz-\([0-9]\)/kernel=\1/p' | lines 20; fi

section end
