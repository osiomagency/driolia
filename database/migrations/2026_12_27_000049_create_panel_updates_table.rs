use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("panel_updates", |table| {
            table.id();
            table.boolean("is_enabled").default(true);
            table.string("latest_version").nullable();
            table.timestamp("checked_at").nullable();
            table.text("error").nullable();
            table.timestamps();
        })
        .await
}
