
CONFIG_DIR='/etc/driolia-agent'

create_account() {
    id driolia-agent > /dev/null 2>&1 && return
    useradd --system --user-group --no-create-home --home-dir /nonexistent \
        --shell "$(command -v nologin || echo /usr/sbin/nologin)" driolia-agent \
        || fail "Impossible de créer le compte driolia-agent."
}

# L'adresse contient le jeton d'installation : passée par l'entrée de curl, elle n'apparaît pas
# dans la liste des processus. La réponse est la clé.
exchange_token() {
    printf 'url = "%s"\n' "$INSTALL_URL" | curl -q -fsS --proto "$PROTOCOL" -m 30 -K - -d ''
}

# Un réglage de ce serveur, que réinstaller l'agent ne change pas.
keep_updates_setting() {
    updates=yes
    if grep -qs "^UPDATES='no'" "$CONFIG_DIR/config"; then updates=no; fi
    command -v openssl > /dev/null 2>&1 \
        || printf '%s\n' "openssl n'est pas installé : le panel ne pourra pas mettre cet agent à jour." >&2
}

confirm() {
    tries=0
    while [ "$tries" -lt 20 ]; do
        answer=$(curl -q -sS --proto "$PROTOCOL" -m 10 -K "$CONFIG_DIR/key" -w '%{http_code}' "$PANEL_URL/agent/sessions" 2>/dev/null) || :
        case $answer in
            *200)
                printf '%s\n' "${answer%200}"
                return
                ;;
        esac
        tries=$((tries + 1))
        sleep 2
    done

    printf '%s\n' "L'agent est installé, mais le panel n'a pas encore reçu ses métriques. Regarde son journal : journalctl -u driolia-agent"
}

main() {
    [ "$(id -u)" -eq 0 ] || fail "Lance cette commande en root, ou remplace « sh » par « sudo sh »."
    [ "$(uname -s)" = Linux ] || fail "L'agent ne fonctionne que sous Linux."
    if [ ! -d /run/systemd/system ] || ! command -v systemctl > /dev/null 2>&1; then
        fail "Ce serveur n'utilise pas systemd, dont l'agent a besoin. Connecte-le en SSH."
    fi
    for tool in curl setsid timeout useradd; do
        command -v "$tool" > /dev/null 2>&1 || fail "Il manque la commande $tool sur ce serveur."
    done
    write_agent | PANEL_URL=$PANEL_URL sh -s check || exit 1
    case $PANEL_URL in
        https://*) PROTOCOL='=https' ;;
        *)
            PROTOCOL='=http'
            printf '%s\n' "Attention : ce panel n'est pas en HTTPS, la clé et les commandes passent en clair sur ton réseau." >&2
            ;;
    esac

    key=$(exchange_token) || fail "Le panel refuse ce lien d'installation : il a déjà servi ou il a expiré. Crée-en un autre dans le panel."
    case $key in
        *[!A-Za-z0-9-]*) fail "Le panel a renvoyé une clé illisible." ;;
        driolia-agent-*) ;;
        *) fail "Le panel a renvoyé une clé illisible." ;;
    esac

    umask 022
    mkdir -p "$CONFIG_DIR" "$LIB_DIR" || exit 1
    keep_updates_setting
    { write_config && printf "UPDATES='%s'\n" "$updates"; } | place "$CONFIG_DIR/config" 644
    (umask 077 && printf 'header = "Authorization: Bearer %s"\n' "$key" > "$CONFIG_DIR/key.new") || exit 1
    if [ "$MODE" = metrics ]; then
        create_account
        chown root:driolia-agent "$CONFIG_DIR/key.new" && chmod 640 "$CONFIG_DIR/key.new" || exit 1
    fi
    mv "$CONFIG_DIR/key.new" "$CONFIG_DIR/key" || exit 1
    place_files

    systemctl daemon-reload
    systemctl enable driolia-agent-update.path > /dev/null 2>&1
    systemctl restart driolia-agent-update.path || printf '%s\n' "Les mises à jour de l'agent ne démarrent pas : systemctl status driolia-agent-update.path" >&2
    systemctl enable driolia-agent > /dev/null 2>&1
    systemctl restart driolia-agent || fail "L'agent n'a pas démarré : journalctl -u driolia-agent"

    confirm
}

main < /dev/null
