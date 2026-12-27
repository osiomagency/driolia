use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    for table in ["alert_rules", "scheduled_commands", "custom_metrics", "dashboards"] {
        tx.schema()
            .alter(table, |table| {
                table.jsonb("scope").default(r#"["all"]"#);
            })
            .await?;
    }

    for update in [
        "update alert_rules set scope = jsonb_build_array('group:' || server_group_id) where server_group_id is not null",
        "update scheduled_commands set scope = jsonb_build_array('group:' || server_group_id) where server_group_id is not null",
        // The server wins when a row has both.
        "update alert_rules set scope = jsonb_build_array('server:' || server_id) where server_id is not null",
        "update scheduled_commands set scope = jsonb_build_array('server:' || server_id) where server_id is not null",
        "update custom_metrics set scope = jsonb_build_array('server:' || server_id) where server_id is not null",
    ] {
        tx.query(update).update().await?;
    }

    for table in ["alert_rules", "scheduled_commands"] {
        tx.schema()
            .alter(table, |table| {
                table.drop_column(["server_id", "server_group_id"]);
            })
            .await?;
    }

    tx.schema()
        .alter("custom_metrics", |table| {
            table.drop_column("server_id");
        })
        .await
}
