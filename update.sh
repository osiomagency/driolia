#!/usr/bin/env bash
# Puts a new version of the panel in place, or leaves everything as it was. `sudo driolia update` runs it.
# The panel stops only while the base is saved and changed, not while the new version is compiled.
set -Eeuo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# shellcheck source=deploy/common.sh
. "$HERE/deploy/common.sh"

usage() {
    cat <<'TEXT'
Usage : sudo driolia update [options]

  --ref <version>    Installer une étiquette, une branche ou un commit précis, au lieu de la dernière version publiée.
  --force            Recompiler même si cette version est déjà en place.
  --help             Afficher cette aide.

Sans dépôt git, télécharge la nouvelle version et lance `sudo bash update.sh` depuis son dossier.
TEXT
}

ref='' force=no
arguments=("$@")

while (($#)); do
    case $1 in
        --ref)
            [[ -n ${2:-} && $2 != -* ]] || die "Il manque une valeur après --ref."
            ref=$2
            shift
            ;;
        --force) force=yes ;;
        -h | --help)
            usage
            exit
            ;;
        *) die "Option inconnue : $1" "Les options : sudo driolia update --help" ;;
    esac
    shift
done

require_root
is_installed || die "Le panel n'est pas installé sur ce serveur." "Pour l'installer : sudo bash install.sh"
require_local_database

# The tags of the Grafana plugin and the trial versions are not versions of the panel.
newest_version() {
    git -C "$SOURCE" tag --list 'v*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1
}

fetch_source() {
    local target history=()

    [[ -e $SOURCE/.git ]] || die "Le panel a été installé sans git : il ne sait pas où chercher la suite." \
        "Télécharge la nouvelle version, puis lance sudo bash update.sh depuis son dossier."
    trusting_git -C "$SOURCE" remote get-url origin >/dev/null 2>&1 || die "Aucun dépôt n'est réglé dans $SOURCE." \
        "Règle-le avec : sudo git -C $SOURCE remote set-url origin <adresse>"
    # Without its whole history, git cannot tell which of two versions comes after the other.
    [[ $(git -C "$SOURCE" rev-parse --is-shallow-repository) == false ]] || history=(--unshallow)
    begin "Recherche d'une nouvelle version"
    trusting_git -C "$SOURCE" fetch --quiet --force --tags --prune "${history[@]}" origin ||
        die "Le dépôt ne répond pas." "Son adresse : $(git -C "$SOURCE" remote get-url origin)"
    finish

    if [[ -n $ref ]]; then
        target=$(git -C "$SOURCE" rev-parse --verify --quiet "refs/remotes/origin/$ref^{commit}" ||
            git -C "$SOURCE" rev-parse --verify --quiet "$ref^{commit}") || die "« $ref » n'existe pas dans le dépôt."
    else
        target=$(git -C "$SOURCE" rev-parse --verify --quiet "$(newest_version)^{commit}") ||
            die "Aucune version n'est publiée dans ce dépôt." "Choisis une branche avec --ref."

        # An older panel could not read the database of the one in place.
        if git -C "$SOURCE" merge-base --is-ancestor "$target" "$(installed_version)" 2>/dev/null; then
            target=$(installed_version)
        fi
    fi

    if [[ $target == "$(installed_version)" && $force == no ]]; then
        say "Le panel est déjà à jour (${target:0:8})."
        exit 0
    fi

    step "Nouvelle version"
    git -C "$SOURCE" log --oneline --no-decorate -n 15 "$(installed_version)..$target" 2>/dev/null | sed 's/^/  /' || true
    git -C "$SOURCE" reset --quiet --hard "$target"
}

if [[ -z ${DRIOLIA_LOCKED:-} ]]; then
    take_lock
    trap halt EXIT

    if [[ $HERE == "$SOURCE" ]]; then
        fetch_source
    else
        keep_source "$HERE"
    fi

    # The new version knows how to install itself.
    DRIOLIA_LOCKED=yes exec bash "$SOURCE/update.sh" "${arguments[@]}"
fi

if [[ $(source_version) == "$(installed_version)" && $force == no ]]; then
    say "Le panel est déjà à jour."
    exit 0
fi

previous=$(readlink -f "$CURRENT")

put_in_place() {
    set -e
    trap halt EXIT
    install_services
    begin "Sauvegarde de la base" size "$BACKUPS"
    systemctl stop "${SERVICES[@]}"
    back_up avant-mise-a-jour
    printf '%s\n' "$BACKUP" >"$BACKUPS/.last"
    finish
    begin "Mise à jour des tables"
    as_panel "$RELEASE" migrate --force >>"$LOG" 2>&1
    use_release "$RELEASE"
    finish
    begin "Redémarrage"
    systemctl start "${SERVICES[@]}"
    is_healthy
    finish
}

go_back() {
    warn "La nouvelle version ne fonctionne pas ici : retour à la précédente."
    journalctl --unit=driolia.service --lines=20 --no-pager >>"$LOG" 2>&1 || true
    systemctl stop "${SERVICES[@]}" || true
    use_release "$previous"

    if [[ -s $BACKUPS/.last ]] && ! restore "$(cat "$BACKUPS/.last")" >>"$LOG" 2>&1; then
        warn "La base n'a pas pu être rétablie. Sa sauvegarde : $(cat "$BACKUPS/.last")"
    fi

    # Its own services and its own command, not those of the version that failed.
    go_back_to_former_source
    install_services || true
    systemctl start "${SERVICES[@]}" || true
    rm -rf "$RELEASE"

    if is_healthy; then
        die "La mise à jour a échoué. Le panel tourne toujours avec la version précédente." "Ce qui s'est passé : $LOG"
    fi

    die "La mise à jour a échoué, et le panel ne répond plus." \
        "Regarde les journaux : sudo driolia logs" "La dernière sauvegarde de la base est dans $BACKUPS."
}

step "Compilation"
is_done=no

clean_up() {
    halt
    remove_swap
    [[ $is_done == yes ]] || go_back_to_former_source
}

trap clean_up EXIT
build_release

step "Mise en place"
rm -f "$BACKUPS/.last"
# From here to the end, a closed SSH session or a Ctrl+C must not leave the panel between two versions.
trap '' INT TERM HUP PIPE
set +e
(put_in_place)
status=$?
set -e
((status == 0)) || go_back
is_done=yes
rm -rf "$SOURCE.old"

keep_last 3 "$RELEASES"/*
keep_last 5 "$BACKUPS"/avant-mise-a-jour-*.dump

step "Le panel est à jour (${RELEASE##*-})"
