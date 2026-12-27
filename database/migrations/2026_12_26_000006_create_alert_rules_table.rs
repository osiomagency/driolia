use laravel::db::Transaction;

/// Name, metric, operator, threshold, minutes before alerting, severity.
const DEFAULT_RULES: [(&str, &str, &str, f64, i64, &str); 20] = [
    ("Serveur injoignable", "up", "below", 1.0, 3, "critical"),
    ("Processeur saturé", "cpu.usage", "above", 90.0, 10, "warning"),
    ("Charge trop élevée", "load.per_core", "above", 2.0, 10, "warning"),
    ("Le processeur attend le disque", "cpu.iowait", "above", 30.0, 10, "warning"),
    ("Mémoire presque pleine", "memory.used_percent", "above", 90.0, 5, "warning"),
    ("Mémoire saturée", "memory.used_percent", "above", 97.0, 5, "critical"),
    ("Swap presque plein", "swap.used_percent", "above", 80.0, 10, "warning"),
    ("Disque presque plein", "disk.used_percent", "above", 80.0, 0, "warning"),
    ("Disque plein", "disk.used_percent", "above", 90.0, 0, "critical"),
    ("Inodes presque épuisés", "disk.inodes_percent", "above", 90.0, 0, "warning"),
    ("Services systemd en échec", "services.failed", "above", 0.0, 5, "warning"),
    ("Conteneurs en mauvaise santé", "docker.unhealthy", "above", 0.0, 5, "warning"),
    ("Température élevée", "system.temperature", "above", 85.0, 5, "warning"),
    ("Horloge en retard", "system.clock_offset", "below", -30.0, 10, "warning"),
    ("Horloge en avance", "system.clock_offset", "above", 30.0, 10, "warning"),
    ("Redémarrage nécessaire", "system.reboot_required", "above", 0.0, 0, "info"),
    ("Correctifs de sécurité à installer", "updates.security", "above", 0.0, 0, "info"),
    ("Sonde en échec", "probe.up", "below", 1.0, 2, "critical"),
    ("Certificat bientôt expiré", "probe.certificate_days", "below", 14.0, 0, "warning"),
    ("Certificat sur le point d'expirer", "probe.certificate_days", "below", 3.0, 0, "critical"),
];

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("alert_rules", |table| {
            table.id();
            table.foreign_id("server_id").nullable().constrained().cascade_on_delete();
            table.string("name");
            table.string("metric");
            table.string("operator");
            table.double("threshold");
            table.integer("for_minutes").default(0);
            table.string("severity");
            table.boolean("is_enabled").default(true);
            table.timestamps();
        })
        .await?;

    for (name, metric, operator, threshold, for_minutes, severity) in DEFAULT_RULES {
        tx.query(
            "insert into alert_rules (name, metric, operator, threshold, for_minutes, severity, is_enabled, created_at, updated_at)
             values ($1, $2, $3, $4, $5, $6, true, current_timestamp, current_timestamp)",
        )
        .bind(name)
        .bind(metric)
        .bind(operator)
        .bind(threshold)
        .bind(for_minutes)
        .bind(severity)
        .insert()
        .await?;
    }

    Ok(())
}
