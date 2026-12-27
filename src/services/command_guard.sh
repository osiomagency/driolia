# Contrôle chaque commande juste avant que bash la lance, dans une boucle, une fonction ou $(…) aussi.
# Au-dessus, le panel pose __driolia_patterns, __driolia_names et __driolia_targets.
# shellcheck shell=bash disable=SC2053,SC2154

__driolia_refuse() {
    printf '%s\n' "« $1 » est bloqué pour ton rôle.${2:+ $2}" >&2
    [[ $- == *i* ]] || exit 126
    return 1
}

# Vrai quand la commande qui commence au mot $2 correspond au motif $1.
__driolia_matches() {
    local -a pattern args
    local part word found first flags='' i
    read -ra pattern <<< "$1"
    [[ ${words[$2]##*/} == ${pattern[0]} ]] || return 1

    args=("${words[@]:$2+1}")
    if [[ ${pattern[0]} == @(sudo|doas) ]]; then
        # Les options qui suivent sont celles de la commande lancée.
        for ((i = 0; i < ${#args[@]}; i++)); do
            if [[ ${args[i]} == -*[ugpCrtTUDRh] ]]; then i=$((i + 1)); elif [[ ${args[i]} != -* ]]; then break; fi
        done
        args=("${args[@]:0:i}")
    fi

    for word in "${args[@]}"; do
        if [[ $word == -[!-]* ]]; then flags+=${word#-}; fi
    done

    for part in "${pattern[@]:1}"; do
        found=''
        # « -rf » s'écrit aussi « -fr » ou « -r -f ». Pas chez find, dont les options sont des mots.
        if [[ $part == -[!-]* && ${pattern[0]} != find ]]; then
            found=1
            for ((i = 1; i < ${#part}; i++)); do
                if [[ $flags != *"${part:i:1}"* ]]; then found=''; fi
            done
        fi

        first=1
        for word in "${args[@]}"; do
            if [[ $word == $part ]]; then found=1; fi
            # GNU accepte « --recur » pour « --recursive ».
            if [[ $part == --* && $word == --?* && $part == "${word%%=*}"* ]]; then found=1; fi
            # Ce qui vient d'une variable peut cacher une option, ou l'action quand rien d'autre ne la donne.
            if [[ $word == [\$\`]* || $word == \{*,* ]] && [[ $part == -* || -n $first ]]; then found=1; fi
            if [[ $word != -* ]]; then first=''; fi
        done
        [[ -n $found ]] || return 1
    done
}

# Contrôle la commande qui commence au mot $1. Avec $2, ce mot n'est peut-être pas une commande.
__driolia_check() {
    local at=$1 name=${words[$1]:-} pattern i after_flag=''
    [[ -n $name ]] || return 0

    case $name in
        '[') return 0 ;;
        *[\$\`\{*?[]*)
            [[ -z ${2:-} ]] || return 0
            __driolia_refuse "${words[at]}" "Écris le nom de la commande en toutes lettres."
            return
            ;;
    esac
    name=${name##*/}

    case $name in
        trap | shopt | enable)
            __driolia_refuse "$name" "Cette commande couperait le contrôle."
            return
            ;;
        set | hash)
            if [[ " ${words[*]:at+1}" == *' +'* || $name == hash && " ${words[*]:at+1}" == *' -'*p* ]]; then
                __driolia_refuse "$name" "Cette commande couperait le contrôle."
                return
            fi
            ;;
    esac

    if [[ $name == $__driolia_names ]]; then
        for pattern in "${__driolia_patterns[@]}"; do
            if __driolia_matches "$pattern" "$at"; then
                __driolia_refuse "$pattern"
                return
            fi
        done
    fi

    case $name in
        # Le premier mot qui n'est ni une option ni sa valeur est une autre commande.
        sudo | doas | env | nohup | nice | ionice | chrt | taskset | timeout | time | setsid | stdbuf | exec | command | builtin | xargs | \
            strace | ltrace | chroot | unshare | nsenter | pkexec | systemd-run | flock | prlimit | setpriv | catchsegv)
            for ((i = at + 1; i < ${#words[@]}; i++)); do
                case ${words[i]} in
                    -* | [0-9]* | [A-Za-z_]*=*) after_flag=1 ;;
                    *)
                        __driolia_check "$i" "$after_flag" || return 1
                        [[ -n $after_flag ]] || return 0
                        after_flag=''
                        ;;
                esac
            done
            ;;
        find)
            for ((i = at + 1; i < ${#words[@]}; i++)); do
                case ${words[i]} in
                    -exec | -execdir | -ok | -okdir) __driolia_check $((i + 1)) || return 1 ;;
                esac
            done
            ;;
        # Le texte qu'ils reçoivent est lancé par un autre programme : chaque mot peut y être une commande.
        sh | bash | dash | zsh | ksh | ash | busybox | su | runuser | ssh | watch | script | parallel)
            pattern="${words[*]:at+1}"
            read -ra words <<< "${pattern//[;|&()<>$'\n']/ }"
            for ((i = 0; i < ${#words[@]}; i++)); do
                __driolia_check "$i" maybe || return 1
            done
            ;;
    esac
}

# Découpe $1 en mots, dans words, sans les guillemets et les \ : r\m, 'rm' et "rm" lancent tous rm.
__driolia_split() {
    local text=$1 word='' quote='' char i depth=0 started=''
    words=()

    for ((i = 0; i < ${#text}; i++)); do
        char=${text:i:1}
        case $char in
            \\)
                if [[ $quote == \' ]]; then
                    word+=$char
                else
                    i=$((i + 1))
                    if [[ ${text:i:1} != $'\n' ]]; then word+=${text:i:1}; fi
                fi
                started=1
                ;;
            \' | \" | \`)
                if [[ -z $quote ]]; then quote=$char; elif [[ $quote == "$char" ]]; then quote=''; else word+=$char; fi
                if [[ $char == \` ]]; then word+=$char; fi
                started=1
                ;;
            '(' | '{')
                # $(…) et ${…} restent d'un seul tenant.
                if [[ $quote != \' && ( $word == *\$ || $depth != 0 ) ]]; then depth=$((depth + 1)); fi
                word+=$char
                started=1
                ;;
            ')' | '}')
                if [[ $quote != \' && $depth != 0 ]]; then depth=$((depth - 1)); fi
                word+=$char
                started=1
                ;;
            [[:space:]\;\|\&\<\>])
                if [[ -n $quote || $depth != 0 ]]; then
                    word+=$char
                else
                    if [[ -n $started ]]; then words+=("$word"); fi
                    word=''
                    started=''
                fi
                ;;
            *)
                word+=$char
                started=1
                ;;
        esac
    done
    if [[ -n $started ]]; then words+=("$word"); fi
}

__driolia_guard() {
    local IFS=$' \t\n' text=$1 flat target at=0
    local -a words

    # Les commandes que lance « eval » passent ici une par une.
    case $text in '(('* | '[['* | 'for '* | 'select '* | 'case '* | 'eval '*) return 0 ;; esac

    flat=${text//[\'\"\\ |]/}
    for target in "${__driolia_targets[@]}"; do
        if [[ $flat == *'>'$target* ]]; then
            __driolia_refuse "> $target"
            return
        fi
    done

    __driolia_split "$text"
    while [[ ${words[at]:-} == [A-Za-z_]*=* ]]; do at=$((at + 1)); done
    if ((at < ${#words[@]})); then __driolia_check "$at"; fi
}

readonly __driolia_patterns __driolia_names __driolia_targets
readonly -f __driolia_refuse __driolia_matches __driolia_check __driolia_split __driolia_guard
shopt -s extdebug
trap '__driolia_guard "$BASH_COMMAND"' DEBUG
