use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    for table in ["scheduled_commands", "custom_metrics"] {
        tx.schema()
            .alter(table, |table| {
                table.boolean("is_limited").default(false);
            })
            .await?;
    }

    // No role but the administrators may run commands as root until it is given the permission. Who wrote a custom
    // metric is not known.
    tx.query("update scheduled_commands set is_limited = true where user_id in (select id from users where role_id <> 1)")
        .update()
        .await?;

    Ok(())
}
