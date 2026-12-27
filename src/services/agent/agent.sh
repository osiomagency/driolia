#!/bin/sh
# Agent Driolia : relie ce serveur au panel en l'appelant lui-même, sans port à ouvrir.
#
#   agent.sh              la boucle principale, lancée par systemd
#   agent.sh update       installe la version signée que l'agent a reçue, lancée par systemd
#   agent.sh uninstall    retire l'agent de ce serveur
#
# Le réglage MODE de /etc/driolia-agent/config décide ici, sur le serveur, de ce qui est permis :
#   full       demande du travail au panel et l'exécute avec le compte de ce service, root
#   metrics    n'envoie que ce qu'affichent les sondes posées sur ce serveur, sans exécuter aucune commande
#
# UPDATES='yes' laisse le panel proposer une nouvelle version de l'agent. Elle n'est installée que
# si elle est plus récente et signée par les auteurs de Driolia, voir « Mise à jour ».

set -u
umask 077

VERSION='3'
CONFIG_DIR='/etc/driolia-agent'
LIB_DIR='/usr/local/lib/driolia-agent'
RUN_DIR='/run'
UNIT_DIR='/etc/systemd/system'

# La sortie d'une commande : au plus tant d'octets, envoyés par morceaux.
MAX_OUTPUT=2000000
PIECE=131072

# La taille permise d'une nouvelle version, et le temps qu'elle a pour joindre le panel.
MAX_RELEASE=1000000
MAX_START=120

UPDATES=no

request=''
failures=0

say() {
    printf '%s\n' "$*" >&2
}

fail() {
    say "$@"
    exit 1
}

# Les secondes depuis le démarrage du serveur, dans NOW. Lu par le shell, sans lancer de programme.
tick() {
    read -r NOW _ < /proc/uptime
    NOW=${NOW%.*}
}

size() {
    wc -c 2>/dev/null < "$1" || echo 0
}

# --- Échanges avec le panel -----------------------------------------------------------------

# Hors de HTTPS, la clé et les commandes passeraient en clair : seulement sur un réseau privé.
choose_protocol() {
    case $PANEL_URL in
        https://*)
            PROTOCOL='=https'
            return
            ;;
        http://*) PROTOCOL='=http' ;;
        *) fail "Adresse du panel non reconnue : $PANEL_URL" ;;
    esac

    host=${PANEL_URL#http://}
    host=${host%%/*}
    case $host in
        '[::1]' | '[::1]:'*) return ;;
        *@*) fail "Adresse du panel non reconnue : $PANEL_URL" ;;
    esac
    host=${host%%:*}
    case $host in
        localhost) return ;;
        *[!0-9.]*) ;;
        127.* | 10.* | 192.168.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].*) return ;;
    esac

    fail "Le panel doit être en HTTPS : $PANEL_URL n'est pas chiffré."
}

# Affiche le code HTTP de la réponse. Toujours dans un sous-shell, que curl remplace : arrêter
# ce sous-shell arrête donc l'appel. L'option -q ignore les .curlrc, qui pourraient désactiver
# la vérification du certificat, et -K garde la clé hors de la liste des processus.
panel() {
    exec curl -q -sS --proto "$PROTOCOL" --connect-timeout 10 -K "$CONFIG_DIR/key" \
        -H "X-Agent-Version: $VERSION" -H "X-Agent-Updates: $UPDATES" -H 'Content-Type: application/octet-stream' \
        -X POST -w '%{http_code}' "$@"
}

# Un appel de la boucle principale, que l'arrêt du service peut interrompre. Remplit STATUS.
ask() {
    panel "$@" > status &
    request=$!
    if wait "$request"; then
        STATUS=$(cat status)
    else
        STATUS=000
    fi
    request=''
}

pause() {
    sleep "$1" &
    request=$!
    wait "$request"
    request=''
}

stop() {
    [ -z "$request" ] || kill "$request" 2>/dev/null
    exit 0
}

# Attend avant de réessayer quand le panel n'a pas répondu comme prévu.
settle() {
    case $STATUS in
        200 | 202 | 204)
            failures=0
            return 0
            ;;
        401)
            say "Le panel refuse la clé de cet agent. Relance la commande d'installation donnée par ses réglages."
            pause 300
            ;;
        *)
            failures=$((failures + 1))
            say "Le panel n'a pas répondu comme prévu (code $STATUS)."
            if [ "$failures" -lt 12 ]; then pause $((failures * 5)); else pause 60; fi
            ;;
    esac

    return 1
}

# --- Accès complet --------------------------------------------------------------------------

serve() {
    # Les fractions de seconde ne sont pas dans la norme.
    TICK=1
    if sleep 0.1 2>/dev/null; then TICK=0.2; fi

    know_account
    until ask -m 30 -o /dev/null -d '' "$PANEL_URL/agent/sessions" && settle; do :; done

    while :; do
        rm -f next
        # Le panel répond dès qu'il a une commande, au plus tard après 25 secondes.
        ask -m 60 -o next -d '' "$PANEL_URL/agent/jobs"
        settle || continue
        # La mise à jour attend ce fichier pour savoir que cette version fonctionne.
        : > accepted

        if [ "$STATUS" = 200 ] && ! launch; then
            say "Le panel a envoyé une commande illisible."
            pause 10
        elif [ "$STATUS" = 202 ]; then
            # Même refusée, elle ne doit pas être redemandée sans arrêt.
            receive_release
            pause 10
        fi
    done
}

# La première ligne donne le numéro et la durée permise, la suite est la commande.
launch() {
    read -r word id limit < next || return 1
    [ "$word" = job ] || return 1
    case $id in '' | *[!0-9]*) return 1 ;; esac
    case $limit in '' | *[!0-9]*) return 1 ;; esac

    job="job-$id"
    mkdir "$job" || return 1
    tail -n +2 next > "$job/command"
    : > "$job/output"
    supervise &
}

# Suit une commande jusqu'au bout. Continue même si l'agent redémarre entre-temps.
supervise() {
    trap - TERM INT HUP
    # Dans son propre groupe de processus, pour pouvoir l'arrêter en entier.
    (
        setsid sh "$LIB_DIR/agent.sh" execute "$job"
        : > "$job/gone"
    ) < /dev/null > /dev/null 2>&1 &

    tick
    started=$NOW
    reported=$NOW
    sent=0
    turn=0
    leaving=0
    timed_out=0
    ended=0
    listened=1

    while [ "$ended" = 0 ]; do
        if [ "$turn" = 0 ] || [ $(($(size "$job/output") - sent)) -le "$PIECE" ]; then
            if [ "$turn" -lt 20 ]; then sleep "$TICK"; else sleep 1; fi
        fi
        turn=$((turn + 1))
        tick

        if [ -f "$job/gone" ]; then
            ended=1
        elif [ -f "$job/code" ]; then
            # La commande est finie, mais a laissé tourner un processus qui garde la sortie ouverte.
            leaving=$((leaving + 1))
            [ "$leaving" -lt 5 ] || ended=1
        elif [ $((NOW - started)) -ge "$limit" ]; then
            timed_out=1
            ended=1
            group=$(cat "$job/group" 2>/dev/null)
            if [ -n "$group" ]; then
                kill -s TERM -- "-$group" 2>/dev/null
                sleep 2
                kill -s KILL -- "-$group" 2>/dev/null
            fi
        elif [ "$listened" = 1 ]; then
            if [ $((NOW - reported)) -ge 15 ] || [ "$(size "$job/output")" -gt "$sent" ]; then
                send_piece ''
            fi
        fi
    done

    code=$(cat "$job/code" 2>/dev/null)
    tries=0
    while [ "$listened" = 1 ] && [ "$tries" -lt 20 ]; do
        ending=''
        if [ $(($(size "$job/output") - sent)) -le "$PIECE" ]; then
            ending="&done=1&timed_out=$timed_out&exit_code=$code"
        fi

        if send_piece "$ending"; then
            [ -z "$ending" ] || break
        else
            tries=$((tries + 1))
            sleep 3
        fi
    done

    rm -rf "$job"
}

send_piece() {
    tail -c "+$((sent + 1))" "$job/output" | head -c "$PIECE" > "$job/piece"
    status=$(panel -m 30 -o /dev/null --data-binary "@$job/piece" "$PANEL_URL/agent/jobs/$id?position=$sent$1")
    # Compté même en cas d'échec : le prochain essai n'est pas immédiat.
    tick
    reported=$NOW

    case $status in
        200 | 204)
            sent=$((sent + $(size "$job/piece")))
            return 0
            ;;
        # Plus personne n'attend cette commande, ou la clé a été révoquée.
        401 | 404 | 410) listened=0 ;;
    esac

    return 1
}

# Ce que les commandes trouvent dans leur environnement, comme après une connexion SSH. Lu une fois pour toutes.
know_account() {
    account=$(id -un)
    entry=$(getent passwd "$account" 2>/dev/null || grep "^$account:" /etc/passwd)
    HOME=$(printf '%s\n' "$entry" | cut -d: -f6)
    SHELL=$(printf '%s\n' "$entry" | cut -d: -f7)
    USER=$account
    LOGNAME=$account
    case $SHELL in '' | */nologin | */false) SHELL=/bin/sh ;; esac
    [ -x "$SHELL" ] || SHELL=/bin/sh
    PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    export HOME SHELL USER LOGNAME PATH
}

# Exécute une commande comme le ferait une connexion SSH : avec le shell du compte, dans son dossier.
execute() {
    cd "$RUN_DIR/driolia-agent-full" || exit 1
    echo "$$" > "$1/group"
    command=$(cat "$1/command")

    {
        (
            cd "$HOME" 2>/dev/null || cd /
            umask 022
            exec "$SHELL" -c "$command"
        ) 2>&1
        echo "$?" > "$1/code.new"
        mv "$1/code.new" "$1/code"
    } | keep "$1/output"
}

# Garde le début de ce qu'il lit et laisse passer le reste. Un seul dd attendrait autrement des
# blocs pleins, ou s'arrêterait trop tôt : il écrit ici chaque ligne dès qu'elle arrive.
keep() {
    kept=0
    while [ "$kept" -lt "$MAX_OUTPUT" ]; do
        dd bs=4096 count=64 2>/dev/null >> "$1" || break
        total=$(size "$1")
        [ "$total" -gt "$kept" ] || break
        kept=$total
    done
    [ "$kept" -lt "$MAX_OUTPUT" ] || printf '\n… (sortie tronquée)\n' >> "$1"
    cat > /dev/null
}

# --- Métriques seulement --------------------------------------------------------------------

measure() {
    # Sans relevé récent auquel les comparer, les compteurs sont lus deux fois.
    twice=1
    inventoried=''
    updates=''
    inventories=0

    while :; do
        tick
        started=$NOW

        if report metrics "$twice"; then
            twice=0
            : > accepted
            # Le panel ne peut rien demander d'autre.
            if [ "$STATUS" = 202 ]; then receive_release; fi

            if [ -z "$inventoried" ] || [ $((started - inventoried)) -ge 3600 ]; then
                inventoried=$started
                take_inventory
            fi
        else
            twice=1
        fi

        tick
        rest=$((60 - NOW + started))
        if [ "$rest" -lt 5 ]; then rest=5; fi
        pause "$rest"
    done
}

# Demander ses mises à jour à apt coûte bien plus que tout le reste : la sonde s'en passe tant que
# rien n'a changé depuis le dernier envoi, sauf une fois par jour.
take_inventory() {
    if [ $((inventories % 24)) = 0 ]; then updates=''; fi
    inventories=$((inventories + 1))

    if report inventory "$updates"; then
        updates=$(awk '/^@@updates_stamp$/ { getline stamp } /^@@updates_(apt|same)$/ { known = 1 } END { if (known) print stamp }' report)
    else
        updates=''
    fi
}

# La réponse du panel n'est pas lue, seulement son code.
report() {
    timeout 120 sh "$LIB_DIR/$1.sh" "${2:-}" < /dev/null 2>/dev/null | head -c 500000 > report
    ask -m 30 -o /dev/null --data-binary @report "$PANEL_URL/agent/reports/$1"
    settle
}

# --- Mise à jour ----------------------------------------------------------------------------
#
# L'agent ne se remplace pas lui-même : il dépose ce que le panel lui donne dans son dossier.
# systemd lance alors « update » en root, sans accès au réseau, qui n'en croit rien avant d'avoir
# vérifié la signature avec la clé posée à l'installation. Le panel n'a pas de quoi signer.

receive_release() {
    [ "$UPDATES" = yes ] || return
    ask -m 60 --max-filesize "$MAX_RELEASE" -o release.part -d '' "$PANEL_URL/agent/release"
    if [ "$STATUS" = 200 ]; then
        mv release.part release
    else
        rm -f release.part
        say "Le panel n'a pas donné la nouvelle version (code $STATUS)."
    fi
}

update() {
    [ "$(id -u)" -eq 0 ] || fail "Cette commande est lancée par systemd."
    # shellcheck source=/dev/null
    . "$CONFIG_DIR/config"
    cd "$RUN_DIR/driolia-agent-update" || exit 1

    received="$RUN_DIR/driolia-agent-$MODE/release"
    if [ -f "$received" ] && [ ! -L "$received" ]; then
        timeout 10 head -c "$MAX_RELEASE" "$received" > received
    fi
    # Sans quoi systemd relancerait cette commande sans fin.
    rm -rf "$RUN_DIR/driolia-agent-full/release" "$RUN_DIR/driolia-agent-metrics/release"
    [ "$UPDATES" = yes ] || fail "Les mises à jour de l'agent sont coupées sur ce serveur."
    [ -s received ] || fail "Aucune nouvelle version à installer."

    # La première ligne est la signature du reste.
    head -n 1 received | openssl base64 -d -A > signature 2>/dev/null
    tail -n +2 received > release.sh
    openssl dgst -sha256 -verify "$LIB_DIR/release.pem" -signature signature release.sh > /dev/null 2>&1 \
        || fail "Signature refusée : cette version ne vient pas des auteurs de Driolia. Rien n'a changé."

    next=$(sed -n '2s/^# version //p' release.sh)
    case $next in '' | *[!0-9]*) fail "Version illisible. Rien n'a changé." ;; esac
    [ "$next" -gt "$VERSION" ] || fail "La version $next n'est pas plus récente que la version $VERSION. Rien n'a changé."

    mkdir previous || exit 1
    cp -p "$LIB_DIR"/* "$UNIT_DIR"/driolia-agent*.* previous/ || fail "Impossible de garder l'ancienne version. Rien n'a changé."

    if MODE=$MODE sh release.sh && start_again; then
        say "Agent passé de la version $VERSION à la version $next."
        return
    fi

    for file in previous/*; do
        case $file in
            *.service | *.path) target=$UNIT_DIR ;;
            *) target=$LIB_DIR ;;
        esac
        name=${file##*/}
        cp -p "$file" "$target/$name.new" && mv "$target/$name.new" "$target/$name"
    done
    start_again || :
    fail "La version $next n'a pas pu joindre le panel : la version $VERSION est remise en place."
}

# Vrai quand le panel a accepté un appel de l'agent relancé. Les commandes en cours continuent.
start_again() {
    systemctl daemon-reload && systemctl stop driolia-agent || return 1
    rm -f "$RUN_DIR/driolia-agent-$MODE/accepted"
    systemctl start driolia-agent || return 1

    waited=0
    while [ "$waited" -lt "$MAX_START" ]; do
        [ ! -f "$RUN_DIR/driolia-agent-$MODE/accepted" ] || return 0
        sleep 2
        waited=$((waited + 2))
    done

    return 1
}

# --- Démarrage ------------------------------------------------------------------------------

uninstall() {
    [ "$(id -u)" -eq 0 ] || fail "Lance cette commande en root, ou ajoute sudo devant."
    if [ -f "$UNIT_DIR/driolia-agent-update.path" ]; then
        systemctl disable --now driolia-agent-update.path
        # Une mise à jour en cours remettrait les fichiers.
        systemctl stop driolia-agent-update.service
    fi
    systemctl disable --now driolia-agent
    rm -f "$UNIT_DIR/driolia-agent.service" "$UNIT_DIR/driolia-agent-update.path" "$UNIT_DIR/driolia-agent-update.service"
    systemctl daemon-reload
    rm -rf "$CONFIG_DIR" "$LIB_DIR" "$RUN_DIR/driolia-agent-full" "$RUN_DIR/driolia-agent-metrics" "$RUN_DIR/driolia-agent-update"
    if id driolia-agent > /dev/null 2>&1; then userdel driolia-agent; fi
    say "Agent retiré de ce serveur."
}

start() {
    # shellcheck source=/dev/null
    . "$CONFIG_DIR/config"
    # Rien ne peut être vérifié sans openssl.
    command -v openssl > /dev/null 2>&1 || UPDATES=no
    choose_protocol
    trap stop TERM INT HUP

    case $MODE in
        full | metrics) work_dir="$RUN_DIR/driolia-agent-$MODE" ;;
        *) fail "MODE doit valoir full ou metrics dans $CONFIG_DIR/config." ;;
    esac
    mkdir -p "$work_dir" && cd "$work_dir" || exit 1

    if [ "$MODE" = metrics ]; then
        measure
    else
        # Ce qu'a laissé un agent interrompu. Les commandes encore suivies touchent à leur dossier.
        find . -name 'job-*' -mmin +10 -exec rm -rf {} + 2>/dev/null
        serve
    fi
}

case ${1:-} in
    '') start ;;
    execute) execute "$2" ;;
    check) choose_protocol ;;
    update) update ;;
    uninstall) uninstall ;;
    *) fail "Commande inconnue : $1" ;;
esac
