use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("server_agents", |table| {
            table.boolean("takes_updates").default(false);
            table.timestamp("update_requested_at").nullable();
            table.timestamp("update_sent_at").nullable();
        })
        .await
}
