use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("access_events", |table| {
            table.integer("attempts").default(1);
            table.timestamp("last_seen_at").nullable();
            table.string("ip_network").length(50).nullable();
            table.index(["kind", "created_at"]);
        })
        .await
}
