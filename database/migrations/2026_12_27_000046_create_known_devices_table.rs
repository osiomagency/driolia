use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("known_devices", |table| {
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            table.string("token_hash").length(64);
            table.string("session_reference").length(32).nullable();
            table.timestamp("created_at");
            table.timestamp("last_seen_at");
            table.unique(["user_id", "token_hash"]);
            table.index("last_seen_at");
        })
        .await
}
