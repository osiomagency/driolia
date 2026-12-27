# Shows that a long step is moving: a turning sign, the time spent and what is being done. Sourced by common.sh.
# shellcheck shell=bash

# After that long without a sign of life, the line says so.
readonly QUIET_SECONDS=90
readonly BAR_WIDTH=20

if [[ $(locale charmap 2>/dev/null) == UTF-8 ]]; then
    readonly FRAMES=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏) DONE_MARK=✓ FAILED_MARK=✗ BAR_FULL=━ BAR_EMPTY=─
else
    readonly FRAMES=('|' / - "\\") DONE_MARK='*' FAILED_MARK='!' BAR_FULL='#' BAR_EMPTY=-
fi

PROGRESS_LABEL=
PROGRESS_START=0
PROGRESS_PID=

duration() {
    if (($1 < 60)); then
        printf '%d s' "$1"
    else
        printf '%d min %02d' $(($1 / 60)) $(($1 % 60))
    fi
}

# begin <label> [what to look at] [its arguments], then `finish`. `die` ends it as a failure.
#   log              the last line written to $LOG
#   size <path>...   what has been added there, for the downloads and the copies
#   crates <count>   how many of these libraries Cargo has compiled, 0 when nobody knows
begin() {
    local owner=$BASHPID

    PROGRESS_LABEL=$1
    PROGRESS_START=$SECONDS
    shift

    # Without a terminal, such as in a file or a CI, one line for each step is enough.
    if [[ -t 1 && ${TERM:-dumb} != dumb ]]; then
        follow "$owner" "$@" &
        PROGRESS_PID=$!
    else
        printf '  %s\n' "$PROGRESS_LABEL" || true
    fi
}

finish() { end_progress "$DONE_MARK" 32; }

halt() { end_progress "$FAILED_MARK" 31; }

end_progress() {
    local mark=$1 color=$2 label=$PROGRESS_LABEL spent=$((SECONDS - PROGRESS_START)) time=''

    [[ -n $label ]] || return 0
    PROGRESS_LABEL=
    ((spent == 0)) || time=" ($(duration "$spent"))"

    if [[ -n $PROGRESS_PID ]]; then
        # KILL: update.sh ignores the other signals while it replaces the version, and so does what it starts.
        kill -KILL "$PROGRESS_PID" 2>/dev/null || true
        wait "$PROGRESS_PID" 2>/dev/null || true
        PROGRESS_PID=
        printf '\r\033[K\033[?25h  \033[%sm%s\033[0m %s\033[2m%s\033[0m\n' "$color" "$mark" "$label" "$time" || true
    elif ((spent >= 5)); then
        printf '  %s %s%s\n' "$mark" "$label" "$time" || true
    fi
}

# Runs beside the step, and stops with the script that started it, however that one ends.
follow() {
    local owner=$1 kind=${2:-} arguments=("${@:3}")
    local pause tick=0 columns=80 detail='' sign='' former_sign='' heard=$SECONDS log_start=0 size_start=0

    set +e
    # Waiting on a pipe where nothing comes spares a `sleep` five times a second.
    exec {pause}<> <(:)
    log_start=$(log_size)
    [[ $kind != size ]] || size_start=$(size_of "${arguments[@]}")
    printf '\033[?25l'

    while kill -0 "$owner" 2>/dev/null; do
        ((tick % 5)) || look
        draw 2>/dev/null || exit 0
        read -rt 0.2 -u "$pause"
        ((tick += 1))
    done

    printf '\r\033[K\033[?25h'
}

log_size() { stat -c %s "$LOG" 2>/dev/null || echo 0; }

size_of() { du -scm -- "$@" 2>/dev/null | awk 'END { print $1 + 0 }'; }

# What this step wrote to the log, not the ones before.
own_log() { tail -c "+$((log_start + 1))" "$LOG" 2>/dev/null | tr '\r' '\n'; }

# Sets the variables of `follow`.
look() {
    local size='' count total name

    { read -r _ columns < <(stty size </dev/tty); } 2>/dev/null
    [[ $columns =~ ^[1-9][0-9]*$ ]] || columns=80
    detail=''

    case $kind in
        log)
            detail=$(own_log | grep '[^[:space:]]' | tail -n 1)
            ;;
        size)
            size=$(($(size_of "${arguments[@]}") - size_start))
            ((size <= 0)) || detail="$size Mo"
            ;;
        crates)
            total=${arguments[0]:-0}
            read -r count name < <(own_log | awk '$1 == "Compiling" { count++; name = $2 } END { print count + 0, name }')

            if ((total == 0)); then
                detail=$name
            elif ((count < total)); then
                detail="$(bar "$count" "$total") $count/$total $name"
            else
                detail="reste le panel lui-même, la partie la plus longue"
            fi
            ;;
        *) return ;;
    esac

    detail=${detail//[^[:print:]]/}
    detail=${detail#"${detail%%[![:space:]]*}"}
    # The compiler can work for minutes without a word: its time on the processor speaks for it.
    sign="$size $(log_size) $(ps -o cputimes= -u "$BUILD_USER" 2>/dev/null | awk '{ total += $1 } END { print total }')"

    if [[ $sign != "$former_sign" ]]; then
        former_sign=$sign
        heard=$SECONDS
    fi
}

bar() {
    local full=$(($1 * BAR_WIDTH / $2)) text='' position

    for ((position = 0; position < BAR_WIDTH; position++)); do
        if ((position < full)); then text+=$BAR_FULL; else text+=$BAR_EMPTY; fi
    done

    printf '%s' "$text"
}

draw() {
    local frame=${FRAMES[tick % ${#FRAMES[@]}]} label=$PROGRESS_LABEL time color=2 room

    time=" ($(duration $((SECONDS - PROGRESS_START))))"

    if [[ -n $kind ]] && ((SECONDS - heard >= QUIET_SECONDS)); then
        detail="rien de nouveau depuis $(duration $((SECONDS - heard)))"
        color=33
    fi

    # A line that wraps could not be drawn over: it is cut to the width of the terminal.
    label=${label:0:$((columns > 25 ? columns - 20 : 5))}
    room=$((columns - ${#label} - ${#time} - 7))
    ((room >= 8)) || room=0

    printf '\r\033[K  \033[36m%s\033[0m %s\033[2m%s\033[0m  \033[%sm%s\033[0m' \
        "$frame" "$label" "$time" "$color" "${detail:0:room}"
}
