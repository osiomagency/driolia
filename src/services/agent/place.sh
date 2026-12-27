LIB_DIR='/usr/local/lib/driolia-agent'
UNIT_DIR='/etc/systemd/system'

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

# Remplace le fichier d'un coup : un agent en marche lit encore l'ancien.
place() {
    cat > "$1.new" && chmod "$2" "$1.new" && mv "$1.new" "$1" || fail "Impossible d'écrire $1."
}

place_files() {
    write_agent | place "$LIB_DIR/agent.sh" 755
    write_release_key | place "$LIB_DIR/release.pem" 644
    write_update_unit | place "$UNIT_DIR/driolia-agent-update.service" 644
    write_update_path | place "$UNIT_DIR/driolia-agent-update.path" 644
    if [ "$MODE" = metrics ]; then
        write_metrics | place "$LIB_DIR/metrics.sh" 755
        write_inventory | place "$LIB_DIR/inventory.sh" 755
        write_metrics_unit | place "$UNIT_DIR/driolia-agent.service" 644
    else
        write_full_unit | place "$UNIT_DIR/driolia-agent.service" 644
    fi
}

