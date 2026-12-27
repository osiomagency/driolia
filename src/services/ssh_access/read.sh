# Reads who can sign in over SSH, and who has been thrown out. Run as root:
#   sh -c "$(cat read.sh)" driolia "$SSH_CONNECTION" "$XDG_SESSION_ID" <panel account or -> <panel fingerprint or ->
# One record per line: a word, then plain numbers or base64. What an account can write (its keys, a name in the
# journal) can therefore never pass for a record. `done` comes last: without it, the answer is incomplete.
exec 2>/dev/null </dev/null
set -f
export LC_ALL=C
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
session=$2 panel=$3 panel_key=$4
max_file=262144

encode() { base64 | tr -d '\n'; }
put() { printf '%s ' "$1"; encode; echo; }

# What sshd would apply to an account that comes from an address, its Match blocks included.
rules_for() {
    sshd -T -C "user=$1,host=$2,addr=$2,laddr=${server_address:-127.0.0.1},lport=${server_port:-22}" |
        grep -E '^(port|permitrootlogin|pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|usepam|authenticationmethods|authorizedkeysfile|authorizedkeyscommand|trustedusercakeys|allowusers|allowgroups|denyusers|denygroups) '
}

# The tokens of AuthorizedKeysFile: %h, %u, %U and %%.
expand() {
    rest=$1 path=
    while [ -n "$rest" ]; do
        case $rest in
            %h*) path=$path$home rest=${rest#??} ;;
            %u*) path=$path$name rest=${rest#??} ;;
            %U*) path=$path$uid rest=${rest#??} ;;
            %%*) path=$path% rest=${rest#??} ;;
            *) path=$path${rest%"${rest#?}"} rest=${rest#?} ;;
        esac
    done
    case $path in /*) ;; *) path=$home/$path ;; esac
}

read_key_file() {
    if [ -L "$path" ] || [ -L "${path%/*}" ]; then
        kind=link
    elif [ ! -e "$path" ]; then
        kind=absent
    elif [ ! -f "$path" ]; then
        return
    elif [ "$(stat -c %s "$path")" -gt "$max_file" ]; then
        kind=large
    else
        kind=file
    fi
    printf 'file %s ' "$kind"
    printf %s "$path" | encode
    printf ' '
    [ ! -f "$path" ] || timeout 5 head -c "$max_file" "$path" | encode
    echo
}

read_accounts() {
    count=0
    getent passwd | while IFS=: read -r name _ uid _ _ home shell; do
        shell=${shell:-/bin/sh}
        case $name in '' | -* | *[!A-Za-z0-9_.@-]*) continue ;; esac
        case $uid in '' | *[!0-9]*) continue ;; esac
        case $shell in */nologin | */false | */sync | */shutdown | */halt) continue ;; esac
        [ -x "$shell" ] || continue

        count=$((count + 1))
        if [ "$count" -gt 100 ]; then
            echo more
            break
        fi

        password=$(getent shadow "$name" | awk -F: '{ print ($2 == "" ? "empty" : $2 ~ /^[!*]/ ? "locked" : "set") }')
        echo "account $name $uid ${password:-unknown}"
        # An address of the Internet that belongs to nobody (RFC 5737).
        rules=$(rules_for "$name" 198.51.100.1)
        printf '%s\n' "$rules" | put rules
        if [ "$name" = "$panel" ] && [ -n "$client" ]; then
            rules_for "$name" "$client" | put panel-rules
        fi
        for pattern in $(printf '%s\n' "$rules" | sed -n 's/^authorizedkeysfile //p'); do
            [ "$pattern" != none ] || continue
            expand "$pattern"
            read_key_file
        done
    done
}

read_sessions() {
    command -v loginctl >/dev/null || return
    loginctl list-sessions --no-legend | while read -r id _; do
        [ "$id" != "$session" ] || continue
        details=$(loginctl show-session "$id" -p Name -p Service -p RemoteHost -p State -p Timestamp)
        case $details in *Service=sshd*) ;; *) continue ;; esac
        since=$(date -d "$(printf '%s\n' "$details" | sed -n 's/^Timestamp=//p')" +%s)
        printf '%s\n' "$details" | put "session ${since:-0}"
    done
}

# Only root writes there with these names: anybody can send a line to the journal in the name of sshd.
read_sign_ins() {
    command -v journalctl >/dev/null || return
    timeout 15 journalctl --reverse --quiet --no-pager --output=short-unix --since=-14days \
        _UID=0 SYSLOG_IDENTIFIER=sshd + _UID=0 SYSLOG_IDENTIFIER=sshd-session |
        grep -F ']: Accepted ' | grep -v -F -e "$panel_key" | head -n 6 | put sign-ins
}

read_fail2ban() {
    if ! command -v fail2ban-client >/dev/null; then
        echo "fail2ban missing"
    elif ! timeout 10 fail2ban-client ping >/dev/null; then
        echo "fail2ban stopped"
    elif ! status=$(timeout 10 fail2ban-client status sshd); then
        echo "fail2ban idle"
    else
        echo "fail2ban watching"
        printf '%s\n' "$status" | put jail
        timeout 10 fail2ban-client get sshd banip --with-time | put bans
        timeout 10 fail2ban-client get sshd actions | put actions
        timeout 10 fail2ban-client get sshd bantime | put bantime
    fi
    for tool in nft iptables apt-get; do
        ! command -v "$tool" >/dev/null || echo "tool $tool"
    done
    [ ! -d /run/systemd/system ] || echo "tool systemd"
}

# The address the panel comes from, and the one it came to.
set -- $1
client=${1%%%*} server_address=${3%%%*} server_port=$4
printf %s "$client" | put client
echo "clock $(date +%s) $(date '+%Y-%m-%dT%H:%M:%S')"

if command -v sshd >/dev/null; then
    # A server that waits for a connection to start sshd does not have this folder yet, and sshd refuses to speak without it.
    [ -d /run/sshd ] || mkdir -m 755 /run/sshd
    echo sshd
    if problem=$(sshd -t 2>&1); then
        put config </etc/ssh/sshd_config
        read_accounts
    else
        printf %s "$problem" | put problem
    fi
fi
read_sessions
read_sign_ins
read_fail2ban
echo done
