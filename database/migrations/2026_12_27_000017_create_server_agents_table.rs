use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("server_agents", |table| {
            table.id();
            table.foreign_id("server_id").unique().constrained().cascade_on_delete();
            table.string("key_hash").length(64).nullable();
            table.string("version").nullable();
            table.timestamp("contacted_at").nullable();
            table.string("install_token").length(64).nullable().unique();
            table.string("install_connection").nullable();
            table.timestamp("install_expires_at").nullable();
            table.timestamps();
        })
        .await
}
