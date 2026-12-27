# Edits one file of keys: sh -c "$(cat edit_keys.sh)" keys <file> <action> <expected sha256, "absent" or "any"> [value] [mode]
#   add <line>      append it
#   remove <lines>  delete them, given to sed: "3d;7d"
#   restore         write the standard input
# Everything else in the file stays as it is, byte for byte, with its owner and its mode.
file=$1 action=$2 expected=$3 value=$4 mode=$5
folder=${file%/*} new=
export LC_ALL=C
umask 077
cd / || exit 1

refuse() {
    echo "$1"
    exit 1
}

if [ -L "$file" ] || [ -L "$folder" ]; then
    refuse "$file passe par un lien symbolique : le panel n'y écrit pas."
fi
if [ -e "$file" ]; then
    [ -f "$file" ] || refuse "$file n'est pas un fichier ordinaire."
    [ "$(id -u)" = 0 ] || [ "$(stat -c %u "$file")" = "$(id -u)" ] || refuse "$file n'appartient pas à ce compte : le panel n'y touche pas."
    mode=$(stat -c %a "$file")
    found=$(sha256sum <"$file")
    found=${found%% *}
else
    found=absent
fi
[ "$expected" = any ] || [ "$expected" = "$found" ] || refuse "$file vient de changer. Recharge la page et recommence."

[ -d "$folder" ] || mkdir -m 700 "$folder" || refuse "$folder n'a pas pu être créé."
trap '[ -z "$new" ] || rm -f "$new"' EXIT
new=$(mktemp "$folder/.driolia.XXXXXX") || refuse "Rien ne peut être écrit dans $folder."
if [ "$found" != absent ]; then
    cp -a "$file" "$new" && chmod u+rw "$new" || refuse "$file n'a pas pu être copié."
fi

case $action in
    add)
        {
            if [ "$found" != absent ]; then
                cat "$file"
                [ -z "$(tail -c 1 "$file")" ] || echo
            fi
            printf '%s\n' "$value"
        } >"$new"
        ;;
    remove) sed "$value" "$file" >"$new" ;;
    restore) cat >"$new" ;;
    *) false ;;
esac || refuse "$file n'a pas pu être écrit."
chmod "$mode" "$new" && mv -f "$new" "$file" || refuse "$file n'a pas pu être remplacé."
