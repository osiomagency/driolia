# What install.sh, update.sh and the `driolia` command share. Sourced, never run.
# shellcheck shell=bash

readonly ROOT=/opt/driolia
readonly SOURCE=$ROOT/source
readonly RELEASES=$ROOT/releases
readonly CURRENT=$ROOT/current
readonly CONFIG=/etc/driolia
readonly ENV_FILE=$CONFIG/driolia.env
readonly DATA=/var/lib/driolia
readonly BACKUPS=/var/backups/driolia
# The tools and the intermediate files of the build. Deleting it only makes the next update slower.
readonly CACHE=/var/cache/driolia
readonly BUILD=$CACHE/build
readonly LOG=/var/log/driolia-build.log
readonly LOCK=/run/lock/driolia.lock
readonly DATABASE=driolia
readonly PANEL_USER=driolia
# The dependencies are compiled by an account that can read neither the settings nor the data of the panel.
readonly BUILD_USER=driolia-build
readonly NODE_LINE=latest-v24.x
readonly SERVICES=(driolia.service driolia-schedule.service)
# Linking the panel takes more memory than a small server has.
readonly BUILD_MEMORY_MB=4000
# What is compiled, and the memory that may have to be borrowed.
readonly BUILD_DISK_MB=7000

# shellcheck source=deploy/progress.sh
. "${BASH_SOURCE[0]%/*}/progress.sh"

# Where the messages go must never stop an update half way, such as when the SSH session ends.
step() { printf '\n\033[1m%s\033[0m\n' "$*" || true; }
say() { printf '  %s\n' "$*" || true; }
warn() { printf '  \033[33m%s\033[0m\n' "$*" >&2 || true; }
die() {
    halt
    printf '\n\033[31m%s\033[0m\n' "$1" >&2 || true
    shift
    [[ $# -eq 0 ]] || printf '  %s\n' "$@" >&2 || true
    exit 1
}

require_root() {
    [[ $EUID -eq 0 ]] || die "Cette commande demande les droits root." "Relance-la avec sudo."
}

take_lock() {
    exec 9>"$LOCK"
    flock -n 9 || die "Une installation ou une mise à jour est déjà en cours."
}

is_installed() { [[ -x $CURRENT/driolia && -f $ENV_FILE ]]; }

# --- Settings -----------------------------------------------------------------

env_value() {
    sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1 | sed -E 's/^"(.*)"$/\1/'
}

set_env() {
    local key=$1 value=$2 file

    file=$(mktemp "$CONFIG/.env.XXXXXX")
    KEY=$key VALUE=$value awk '
        index($0, ENVIRON["KEY"] "=") == 1 { if (!done) print ENVIRON["KEY"] "=" ENVIRON["VALUE"]; done = 1; next }
        { print }
        END { if (!done) print ENVIRON["KEY"] "=" ENVIRON["VALUE"] }
    ' "$ENV_FILE" >"$file"
    chown "root:$PANEL_USER" "$file"
    chmod 640 "$file"
    mv "$file" "$ENV_FILE"
}

# --- Source -------------------------------------------------------------------

# Root reads here a repository that belongs to whoever cloned it, which git refuses by default.
trusting_git() {
    local config status=0

    config=$(mktemp)
    printf '[safe]\n\tdirectory = *\n' >"$config"
    GIT_CONFIG_GLOBAL=$config git "$@" || status=$?
    rm -f "$config"

    return "$status"
}

has_commits() { trusting_git -C "$1" rev-parse --verify --quiet HEAD >/dev/null 2>&1; }

# Keep a copy that only root can change: the updates are run from it.
keep_source() {
    local from=$1 origin

    rm -rf "$SOURCE.new"

    if [[ -e $from/.git ]] && has_commits "$from"; then
        if [[ -n $(trusting_git -C "$from" status --porcelain --untracked-files=no) ]]; then
            warn "Les modifications qui ne sont pas dans un commit de $from sont laissées de côté."
        fi

        trusting_git clone --quiet --no-hardlinks "$from" "$SOURCE.new"
        origin=$(trusting_git -C "$from" remote get-url origin 2>/dev/null || true)
        [[ -z $origin ]] || git -C "$SOURCE.new" remote set-url origin "$origin"
    else
        mkdir -p "$SOURCE.new"
        tar -C "$from" --exclude=./target --exclude=./node_modules --exclude=./.env --exclude=./storage/app \
            --exclude=./public/hot --exclude=./public/build -cf - . | tar -C "$SOURCE.new" --no-same-owner -xf -
    fi

    # The former one stays until the new version runs.
    if [[ -d $SOURCE ]]; then
        rm -rf "$SOURCE.old"
        mv "$SOURCE" "$SOURCE.old"
    fi

    mv "$SOURCE.new" "$SOURCE"
}

# The source of the panel in place: its commands and its next update come from it.
go_back_to_former_source() {
    if [[ -d $SOURCE.old ]]; then
        rm -rf "$SOURCE"
        mv "$SOURCE.old" "$SOURCE"
    elif [[ -e $SOURCE/.git ]]; then
        git -C "$SOURCE" reset --quiet --hard "$(installed_version)" || true
    fi
}

source_version() {
    if [[ -e $SOURCE/.git ]]; then
        git -C "$SOURCE" rev-parse HEAD
    else
        # Without git, the content is the version.
        (cd "$SOURCE" && find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-40)
    fi
}

installed_version() { cat "$CURRENT/VERSION" 2>/dev/null || true; }

# --- Build --------------------------------------------------------------------

as_builder() {
    local variables=(HOME="$CACHE" CARGO_HOME="$CACHE/cargo" RUSTUP_HOME="$CACHE/rustup" LANG=C.UTF-8
        PATH="$CACHE/cargo/bin:$CACHE/node/bin:/usr/local/bin:/usr/bin:/bin") name

    for name in http_proxy https_proxy no_proxy HTTPS_PROXY HTTP_PROXY NO_PROXY; do
        [[ -z ${!name:-} ]] || variables+=("$name=${!name}")
    done

    runuser -u "$BUILD_USER" -- env -i "${variables[@]}" "$@"
}

download() { as_builder curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 20 -o "$2" "$1"; }

prepare_rust() {
    local triple required installed base=https://static.rust-lang.org/rustup/dist

    triple=$(uname -m)-unknown-linux-gnu
    required=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$SOURCE/Cargo.toml")

    if [[ ! -x $CACHE/cargo/bin/rustup ]]; then
        begin "Installation de Rust" size "$CACHE/downloads" "$CACHE/cargo" "$CACHE/rustup"
        as_builder mkdir -p "$CACHE/downloads"
        download "$base/$triple/rustup-init" "$CACHE/downloads/rustup-init" || return 1
        download "$base/$triple/rustup-init.sha256" "$CACHE/downloads/rustup-init.sha256" || return 1
        [[ $(cut -d' ' -f1 "$CACHE/downloads/rustup-init.sha256") == $(sha256sum "$CACHE/downloads/rustup-init" | cut -d' ' -f1) ]] ||
            die "Le programme d'installation de Rust téléchargé est abîmé." "Relance la commande."
        as_builder chmod +x "$CACHE/downloads/rustup-init"
        as_builder "$CACHE/downloads/rustup-init" -y --no-modify-path --profile minimal --default-toolchain stable \
            >>"$LOG" 2>&1 || return 1
        as_builder rm -rf "$CACHE/downloads"
        finish
    fi

    installed=$(as_builder rustc --version | cut -d' ' -f2) || return 1

    if [[ $(printf '%s\n%s\n' "$required" "$installed" | sort -V | head -n 1) != "$required" ]]; then
        begin "Mise à jour de Rust ($installed, il faut $required)" size "$CACHE/rustup"
        as_builder rustup update stable --no-self-update >>"$LOG" 2>&1 || return 1
        finish
    fi
}

prepare_node() {
    local machine archive base=https://nodejs.org/dist/$NODE_LINE

    [[ ! -x $CACHE/node/bin/node || $(cat "$CACHE/node/line" 2>/dev/null) != "$NODE_LINE" ]] || return 0

    case $(uname -m) in
        x86_64) machine=x64 ;;
        aarch64) machine=arm64 ;;
    esac

    begin "Installation de Node.js" size "$CACHE/downloads" "$CACHE/node"
    as_builder rm -rf "$CACHE/downloads" "$CACHE/node"
    as_builder mkdir -p "$CACHE/downloads" "$CACHE/node"
    download "$base/SHASUMS256.txt" "$CACHE/downloads/SHASUMS256.txt" || return 1
    archive=$(awk -v name="linux-$machine.tar.xz" 'index($2, name) { print $2 }' "$CACHE/downloads/SHASUMS256.txt")
    download "$base/$archive" "$CACHE/downloads/$archive" || return 1
    (cd "$CACHE/downloads" && grep -F " $archive" SHASUMS256.txt | sha256sum --check --status) ||
        die "L'archive de Node.js téléchargée est abîmée." "Relance la commande."
    as_builder tar -C "$CACHE/node" --strip-components=1 -xJf "$CACHE/downloads/$archive" || return 1
    as_builder sh -c "echo $NODE_LINE > '$CACHE/node/line'; rm -rf '$CACHE/downloads'"
    finish
}

memory_mb() { awk '/^(MemTotal|SwapTotal):/ { total += $2 } END { print int(total / 1024) }' /proc/meminfo; }

SWAP_FILE=

add_swap() {
    local missing=$((BUILD_MEMORY_MB - $(memory_mb)))

    ((missing > 0)) || return 0

    # Where the account that compiles cannot reach it.
    SWAP_FILE=$ROOT/swap
    rm -f "$SWAP_FILE"
    begin "Peu de mémoire ici : $missing Mo empruntés au disque le temps de la compilation" size "$SWAP_FILE"

    if (umask 077 && dd if=/dev/zero of="$SWAP_FILE" bs=1M count="$missing" status=none) &&
        mkswap "$SWAP_FILE" >/dev/null && swapon "$SWAP_FILE" 2>/dev/null; then
        finish
    else
        halt
        rm -f "$SWAP_FILE"
        SWAP_FILE=
        warn "Ce serveur refuse un fichier d'échange : la compilation peut échouer."
    fi
}

remove_swap() {
    [[ -n $SWAP_FILE ]] || return 0
    swapoff "$SWAP_FILE" 2>/dev/null || true
    rm -f "$SWAP_FILE"
    SWAP_FILE=
}

show_log_and_die() {
    halt
    remove_swap
    tail -n 25 "$LOG" >&2 || true
    die "$1" "Le journal complet : $LOG"
}

# How many libraries the panel is made of on this machine, itself included.
count_crates() {
    as_builder sh -c "cd '$BUILD' && cargo tree --locked --edges normal,build --prefix none" 2>>"$LOG" |
        awk 'NF { print $1, $2 }' | sort -u | wc -l
}

RELEASE=

# Compile what is in $SOURCE and put it in a new directory of $RELEASES. The panel keeps running meanwhile.
build_release() {
    local free jobs processors version crates=0

    version=$(source_version)
    free=$(df --output=avail -m "$CACHE" | tail -n 1)

    if [[ ! -d $BUILD/target ]] && ((free < BUILD_DISK_MB)); then
        die "Il faut $((BUILD_DISK_MB / 1000)) Go libres dans $CACHE pour compiler le panel, il en reste $((free / 1000))."
    fi

    (umask 077 && : >"$LOG")
    prepare_rust || show_log_and_die "Rust ne s'est pas installé."
    prepare_node || show_log_and_die "Node.js ne s'est pas installé."

    as_builder mkdir -p "$BUILD"
    find "$BUILD" -mindepth 1 -maxdepth 1 ! -name target ! -name node_modules -exec rm -rf {} +
    # The files get the time of the copy: Cargo would take an older one for already compiled.
    tar -C "$SOURCE" --exclude=./.git -cf - . | as_builder tar -C "$BUILD" -xmf -

    begin "Préparation de l'interface" log
    as_builder sh -c "cd '$BUILD' && npm ci --no-audit --no-fund && npm run build" >>"$LOG" 2>&1 ||
        show_log_and_die "L'interface n'a pas pu être préparée."
    finish

    begin "Téléchargement des bibliothèques" size "$CACHE/cargo"
    as_builder sh -c "cd '$BUILD' && cargo fetch --locked --target '$(uname -m)-unknown-linux-gnu'" >>"$LOG" 2>&1 ||
        show_log_and_die "Les bibliothèques n'ont pas pu être téléchargées."
    # What an earlier build left is not compiled again: the count would never be reached.
    [[ -d $BUILD/target/release ]] || crates=$(count_crates) || crates=0
    finish

    add_swap
    processors=$(nproc)
    jobs=$(($(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo) / 1000))
    ((jobs >= 1)) || jobs=1
    ((jobs <= processors)) || jobs=$processors

    say "La compilation prend de quelques minutes à une demi-heure selon le serveur."
    say "Pour en voir le détail depuis un autre terminal : sudo tail -f $LOG"
    begin "Compilation du panel" crates "$crates"
    as_builder sh -c "cd '$BUILD' && CARGO_TARGET_DIR='$BUILD/target' nice -n 10 cargo build --release --locked --jobs $jobs" \
        >>"$LOG" 2>&1 || show_log_and_die "Le panel n'a pas pu être compilé."
    finish
    remove_swap

    RELEASE=$RELEASES/$(date +%Y%m%d-%H%M%S)-${version:0:8}
    install -d -m 755 "$RELEASE" "$RELEASE/resources"
    install -m 755 "$BUILD/target/release/driolia" "$RELEASE/driolia"
    cp -R "$BUILD/public" "$BUILD/lang" "$RELEASE/"
    cp -R "$BUILD/resources/views" "$RELEASE/resources/"
    chown -hR root:root "$RELEASE"
    chmod -R u=rwX,go=rX "$RELEASE"
    ln -s "$ENV_FILE" "$RELEASE/.env"
    ln -s "$DATA/storage" "$RELEASE/storage"
    printf '%s\n' "$version" >"$RELEASE/VERSION"
}

# --- Database -----------------------------------------------------------------

as_postgres() { (cd / && runuser -u postgres -- "$@"); }

sql() { as_postgres env PGOPTIONS="--client-min-messages=warning" psql -XqAt -v ON_ERROR_STOP=1 "$@"; }

require_local_database() {
    [[ $(env_value DATABASE_URL) =~ @(127\.0\.0\.1|localhost)(:[0-9]+)?/$DATABASE$ ]] ||
        die "La base du panel n'est pas celle que l'installation a créée." \
            "Ce script ne sait sauvegarder et rétablir que la base « $DATABASE » de ce serveur."
}

BACKUP=

# The backups named here are never deleted, except those of the updates: see `keep_last`.
back_up() {
    BACKUP=$BACKUPS/$1-$(date +%Y%m%d-%H%M%S).dump
    install -d -m 700 "$BACKUPS"
    (umask 077 && as_postgres pg_dump --format=custom "$DATABASE" >"$BACKUP.part")
    mv "$BACKUP.part" "$BACKUP"
}

# The base in place is only dropped once the whole backup has been read back.
restore() {
    local file=$1 fresh=${DATABASE}_restore

    sql -d postgres -c "DROP DATABASE IF EXISTS $fresh" -c "CREATE DATABASE $fresh OWNER $PANEL_USER" &&
        as_postgres pg_restore --exit-on-error --dbname="$fresh" <"$file" &&
        sql -d postgres -c "DROP DATABASE IF EXISTS $DATABASE WITH (FORCE)" \
            -c "ALTER DATABASE $fresh RENAME TO $DATABASE"
}

keep_last() {
    local count=$1 current
    shift
    current=$(readlink -f "$CURRENT" || true)

    printf '%s\n' "$@" | sort -r | tail -n "+$((count + 1))" | while read -r old; do
        [[ $old == "$current" || ! -e $old ]] || rm -rf "$old"
    done
}

# --- Running the panel ----------------------------------------------------------

as_panel() {
    local directory=$1
    shift
    (cd "$directory" && exec runuser -u "$PANEL_USER" -- \
        env -i PATH=/usr/bin:/bin LANG=C.UTF-8 TERM="${TERM:-dumb}" ./driolia "$@")
}

use_release() {
    ln -sfn "$1" "$CURRENT.new"
    mv -T "$CURRENT.new" "$CURRENT"
}

install_services() {
    install -m 644 "$SOURCE/deploy/driolia.service" "$SOURCE/deploy/driolia-schedule.service" /etc/systemd/system/
    install -m 755 "$SOURCE/deploy/driolia" /usr/local/sbin/driolia
    systemctl daemon-reload
    systemctl enable --quiet "${SERVICES[@]}"
}

# The panel answers, its pages reach the database, and the collection runs.
is_healthy() {
    local port host url tries code

    port=$(env_value SERVER_PORT)
    url=$(env_value APP_URL)
    host=${url#*://}

    for ((tries = 0; tries < 45; tries++)); do
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "Host: $host" "http://127.0.0.1:$port/login" || true)

        # 403: the rules of the panel only let some addresses in, and this one is not among them.
        if [[ $code =~ ^([23]..|403)$ ]]; then
            # A service that stops right away still looks active for a moment.
            sleep 2
            systemctl is-active --quiet "${SERVICES[@]}" && return 0
        fi

        sleep 1
    done

    return 1
}
