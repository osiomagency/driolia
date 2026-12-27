use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("roles", |table| {
            table.json("allowed_commands").default("[]");
        })
        .await?;

    for table in ["roles", "scheduled_commands", "custom_metrics"] {
        tx.schema()
            .alter(table, |table| {
                table.json("blocked_commands").default("[]");
            })
            .await?;
    }

    Ok(())
}
