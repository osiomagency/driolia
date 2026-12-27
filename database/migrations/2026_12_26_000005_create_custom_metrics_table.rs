use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("custom_metrics", |table| {
            table.id();
            table.foreign_id("server_id").nullable().constrained().cascade_on_delete();
            table.string("name");
            table.text("command");
            table.string("unit");
            table.timestamps();
        })
        .await
}
