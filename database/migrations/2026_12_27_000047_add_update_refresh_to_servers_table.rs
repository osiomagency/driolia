use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("servers", |table| {
            table.boolean("refreshes_updates").default(false);
            table.timestamp("updates_refreshed_at").nullable();
            table.text("updates_refresh_error").nullable();
        })
        .await
}
