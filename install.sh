#!/usr/bin/env bash
# Installs the panel on a Debian or Ubuntu server: PostgreSQL, the panel and its collection as services, and HTTPS.
# Running it again picks up where it stopped, or changes the address.
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# shellcheck source=deploy/common.sh
. "$HERE/deploy/common.sh"

readonly CADDY_FILE=/etc/caddy/driolia.caddy

usage() {
    cat <<'TEXT'
Usage : sudo bash install.sh [options]

Sans option, l'adresse du panel est demandée.

  --domain <nom>     Nom de domaine du panel, par exemple panel.exemple.fr.
                     Il doit déjà pointer vers ce serveur.
  --local            Pas de nom de domaine : le panel ne s'ouvre que depuis ce serveur,
                     ou par un tunnel SSH.
  --email <adresse>  Adresse du premier administrateur.
  --port <numéro>    Port local du panel (8010 par défaut).
  --no-proxy         Ne pas installer Caddy : un autre proxy s'occupe du HTTPS.
  --internal-tls     Certificat signé par ce serveur, pour un nom qui n'existe pas sur Internet.
  --yes              Ne poser aucune question.
  --help             Afficher cette aide.
TEXT
}

domain='' email='' port='' is_local=no with_proxy=yes internal_tls=no asks=yes

while (($#)); do
    case $1 in
        --domain | --email | --port)
            [[ -n ${2:-} ]] || die "Il manque une valeur après $1."
            printf -v "${1#--}" '%s' "$2"
            shift
            ;;
        --local) is_local=yes ;;
        --no-proxy) with_proxy=no ;;
        --internal-tls) internal_tls=yes ;;
        --yes) asks=no ;;
        -h | --help)
            usage
            exit
            ;;
        *) die "Option inconnue : $1" "Les options : bash install.sh --help" ;;
    esac
    shift
done

[[ -t 0 && -t 1 ]] || asks=no

# --- Checks -------------------------------------------------------------------

check_system() {
    local id='' version=''

    [[ $(uname -s) == Linux && -r /etc/os-release ]] || die "Le panel s'installe sur Linux."
    id=$(. /etc/os-release && echo "${ID:-}")
    version=$(. /etc/os-release && echo "${VERSION_ID:-0}")

    case $id in
        debian) ((${version%%.*} >= 12)) || die "Il faut Debian 12 ou plus récent." ;;
        ubuntu) ((${version%%.*} >= 24)) || die "Il faut Ubuntu 24.04 ou plus récent." ;;
        *) die "Ce script connaît Debian et Ubuntu." "Pour un autre système, le README donne les étapes à la main." ;;
    esac

    case $(uname -m) in
        x86_64 | aarch64) ;;
        *) die "Il faut un processeur x86_64 ou ARM 64 bits." ;;
    esac

    [[ -d /run/systemd/system ]] || die "Il faut un système démarré avec systemd."
}

listener_of() { ss -Hltnp "sport = :$1" 2>/dev/null | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -n 1; }

check_ports() {
    local name number

    if ! systemctl is-active --quiet driolia.service && [[ -n $(ss -Hltn "sport = :$port") ]]; then
        die "Le port $port est déjà pris par « $(listener_of "$port") »." "Choisis-en un autre avec --port."
    fi

    [[ $is_local == no && $with_proxy == yes ]] || return 0

    for number in 80 443; do
        name=$(listener_of "$number")
        [[ -z $name || $name == caddy ]] || die "Le port $number est déjà pris par « $name »." \
            "Relance avec --no-proxy, puis ajoute le panel à ce proxy : le README donne un exemple pour nginx."
    done
}

choose_address() {
    local current=''

    [[ ! -f $ENV_FILE ]] || current=$(env_value APP_URL)
    [[ $is_local == no || -z $domain ]] || die "Choisis entre --domain et --local."

    if [[ $is_local == no && -z $domain && $current == https://* ]]; then
        domain=${current#https://}
    elif [[ $is_local == no && -z $domain && -n $current ]]; then
        is_local=yes
    elif [[ $is_local == no && -z $domain ]]; then
        [[ $asks == yes ]] || die "Donne l'adresse du panel avec --domain, ou choisis --local."
        printf '\nNom de domaine du panel, par exemple panel.exemple.fr.\n'
        printf 'Il doit déjà pointer vers ce serveur. Laisse vide pour un accès local seulement.\n'
        read -rp '> ' domain
        [[ -n $domain ]] || is_local=yes
    fi

    domain=${domain#http*://}
    domain=${domain%/}
    domain=${domain,,}
    [[ $is_local == yes || $domain =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]*[a-z][a-z0-9-]*$ ]] ||
        die "« $domain » n'est pas un nom de domaine." "Donne-le comme ceci : panel.exemple.fr"

    [[ -n $port || ! -f $ENV_FILE ]] || port=$(env_value SERVER_PORT)
    port=${port:-8010}
    { [[ $port =~ ^[0-9]{4,5}$ ]] && ((port >= 1024 && port <= 65535)); } ||
        die "Le port doit être un nombre entre 1024 et 65535."
}

# --- Steps --------------------------------------------------------------------

install_packages() {
    local packages=(ca-certificates curl xz-utils git build-essential postgresql openssl)

    [[ $is_local == yes || $with_proxy == no ]] || packages+=(caddy)
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
    (umask 077 && : >"$LOG")
    begin "Installation de PostgreSQL et des outils de compilation" log
    { apt-get update && apt-get install -y --no-install-recommends "${packages[@]}"; } >>"$LOG" 2>&1 ||
        show_log_and_die "Les paquets ne se sont pas installés."
    finish
}

create_accounts() {
    getent passwd "$PANEL_USER" >/dev/null ||
        useradd --system --user-group --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin "$PANEL_USER"
    getent passwd "$BUILD_USER" >/dev/null ||
        useradd --system --user-group --home-dir "$CACHE" --no-create-home --shell /usr/sbin/nologin "$BUILD_USER"

    install -d -m 755 "$ROOT" "$RELEASES"
    install -d -m 750 -o root -g "$PANEL_USER" "$CONFIG"
    install -d -m 750 -o "$PANEL_USER" -g "$PANEL_USER" "$DATA" "$DATA/storage" "$DATA/storage/app" "$DATA/storage/logs"
    install -d -m 750 -o "$BUILD_USER" -g "$BUILD_USER" "$CACHE"
}

create_database() {
    local password database_port

    begin "Création de la base du panel"
    systemctl enable --quiet --now postgresql
    as_postgres pg_isready --quiet --timeout=30 || die "PostgreSQL ne répond pas." "Regarde : sudo systemctl status postgresql"

    if [[ $(sql -d postgres -c "SELECT count(*) FROM pg_database WHERE datname = '$DATABASE'") != 0 ]]; then
        die "Une base « $DATABASE » existe déjà, mais pas ses réglages ($ENV_FILE)." \
            "Remets ce fichier en place, ou supprime la base si elle ne sert plus."
    fi

    password=$(openssl rand -hex 24)
    database_port=$(sql -d postgres -c 'SHOW port')
    # On the standard input: the arguments of a program can be read by every account of the server.
    sql -d postgres <<SQL
SELECT 'CREATE ROLE $PANEL_USER' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$PANEL_USER') \gexec
ALTER ROLE $PANEL_USER LOGIN PASSWORD '$password';
CREATE DATABASE $DATABASE OWNER $PANEL_USER ENCODING 'UTF8' TEMPLATE template0;
SQL

    # Written last, and at once: with it, this step is done.
    (umask 077 && cp "$SOURCE/.env.example" "$CONFIG/driolia.env.new")
    mv "$CONFIG/driolia.env.new" "$ENV_FILE"
    set_env DATABASE_URL "postgres://$PANEL_USER:$password@127.0.0.1:$database_port/$DATABASE"
    set_env APP_KEY "base64:$(openssl rand -base64 32)"
    finish
}

write_settings() {
    set_env APP_ENV production
    set_env APP_DEBUG false
    set_env SERVER_HOST 127.0.0.1
    set_env SERVER_PORT "$port"

    if [[ $is_local == yes ]]; then
        set_env APP_URL "http://localhost:$port"
        set_env PANEL_TRUSTED_PROXIES ''
    else
        set_env APP_URL "https://$domain"
        set_env PANEL_TRUSTED_PROXIES 127.0.0.1
    fi
}

configure_caddy() {
    local tls=''

    [[ $internal_tls == no ]] || tls=$'\ttls internal\n'
    cat >"$CADDY_FILE" <<CADDY
# Written by install.sh of the panel, which replaces it when it is run again.
$domain {
$tls	@assets path /build/*
	encode @assets zstd gzip

	reverse_proxy 127.0.0.1:$port {
		transport http {
			# The panel closes its idle connections after 75 seconds: Caddy must not reuse one at that moment.
			keepalive 60s
		}
	}
}
CADDY

    # The example page that comes with the package leaves its place. A file someone wrote is completed.
    [[ -f /etc/caddy/Caddyfile ]] || : >/etc/caddy/Caddyfile

    if grep -q '^:80 {' /etc/caddy/Caddyfile && grep -q 'root \* /usr/share/caddy' /etc/caddy/Caddyfile &&
        [[ $(grep -cE '^[^#[:space:]].*\{' /etc/caddy/Caddyfile) == 1 ]]; then
        cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.example
        printf 'import %s\n' "$CADDY_FILE" >/etc/caddy/Caddyfile
    elif ! grep -qF "import $CADDY_FILE" /etc/caddy/Caddyfile; then
        printf '\nimport %s\n' "$CADDY_FILE" >>/etc/caddy/Caddyfile
    fi

    caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >>"$LOG" 2>&1 ||
        die "La configuration de Caddy n'est pas valide." "Regarde /etc/caddy/Caddyfile et la fin de $LOG."
    systemctl enable --quiet caddy
    systemctl reload-or-restart caddy

    if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
        ufw allow 80/tcp >/dev/null
        ufw allow 443/tcp >/dev/null
        say "Ports 80 et 443 ouverts dans le pare-feu"
    fi
}

# A former address must stop leading to the panel.
leave_caddy() {
    rm -f "$CADDY_FILE"
    sed -i "\\#^import $CADDY_FILE\$#d" /etc/caddy/Caddyfile

    if grep -qE '^[^#[:space:]]' /etc/caddy/Caddyfile; then
        systemctl reload-or-restart caddy
    else
        systemctl disable --quiet --now caddy
    fi
}

answers_from_outside() {
    local options=(-fsS -o /dev/null --max-time 5) tries

    [[ $internal_tls == no ]] || options+=(-k --resolve "$domain:443:127.0.0.1")

    for ((tries = 0; tries < 20; tries++)); do
        curl "${options[@]}" "https://$domain/up" 2>/dev/null && return 0
        sleep 2
    done

    return 1
}

create_administrator() {
    [[ $(sql -d "$DATABASE" -c 'SELECT count(*) FROM users') == 0 ]] || return 0

    if [[ $asks == yes ]]; then
        step "Ton compte administrateur"
        [[ -n $email ]] || read -rp '  Ton adresse e-mail : ' email
        as_panel "$CURRENT" panel:user "$email" && return 0
    fi

    has_account=no
}

# --- Installation -------------------------------------------------------------

clean_up() {
    halt
    remove_swap
}

require_root
trap clean_up EXIT
check_system
take_lock
choose_address
check_ports

step "1/5 Paquets du système"
install_packages
create_accounts
[[ $HERE == "$SOURCE" ]] || is_installed || keep_source "$HERE"

step "2/5 Base de données"
[[ -f $ENV_FILE ]] || create_database
require_local_database
say "PostgreSQL est prêt"

if is_installed; then
    step "3/5 Panel"
    say "Déjà installé. Pour une nouvelle version : sudo driolia update"
else
    step "3/5 Panel"
    build_release
fi

step "4/5 Mise en route"
write_settings

if [[ -n $RELEASE ]]; then
    begin "Préparation des tables"
    as_panel "$RELEASE" migrate --force >>"$LOG" 2>&1 || show_log_and_die "La base n'a pas pu être préparée."
    use_release "$RELEASE"
    finish
fi

begin "Démarrage du panel et de la collecte"
install_services
systemctl restart "${SERVICES[@]}"
is_healthy || die "Le panel ne répond pas." "Regarde les journaux : sudo driolia logs"
finish
say "Ils démarreront aussi avec le serveur"

step "5/5 Adresse"

if [[ $is_local == yes ]]; then
    [[ ! -f $CADDY_FILE ]] || leave_caddy

    say "http://localhost:$port, depuis ce serveur seulement"
elif [[ $with_proxy == no ]]; then
    [[ ! -f $CADDY_FILE ]] || leave_caddy
    say "Le panel attend ton proxy sur http://127.0.0.1:$port, pour https://$domain"
else
    configure_caddy
    begin "Certificat HTTPS de $domain"

    if answers_from_outside; then
        finish
        say "https://$domain répond"
    else
        halt
        warn "https://$domain ne répond pas encore."
        warn "Vérifie que ce nom pointe vers ce serveur et que les ports 80 et 443 sont ouverts chez ton hébergeur."
        warn "Le certificat se demandera tout seul ensuite. Pour suivre : sudo journalctl -u caddy -f"
    fi
fi

rm -rf "$SOURCE.old"
has_account=yes
create_administrator

step "Le panel est installé"

if [[ $is_local == yes ]]; then
    say "Depuis ton ordinateur : ssh -L $port:localhost:$port utilisateur@ce-serveur"
    say "Puis ouvre http://localhost:$port"
else
    say "Ouvre https://$domain"
fi

[[ $has_account == yes ]] || say "Crée ton compte : sudo driolia panel:user ${email:-ton@adresse.fr}"
say "Mettre à jour : sudo driolia update"
say "Garde une copie de $ENV_FILE ailleurs : sans lui, une sauvegarde de la base ne se relit pas en entier."
