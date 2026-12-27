use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("server_agents", |table| {
            table.string("update_version").nullable();
        })
        .await?;

    tx.schema()
        .alter("panel_updates", |table| {
            table.boolean("updates_agents").default(true);
        })
        .await
}
