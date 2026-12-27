use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("notification_channels", |table| {
            table.id();
            table.string("name");
            table.string("type");
            table.text("settings");
            table.string("minimum_severity");
            table.boolean("is_enabled").default(true);
            table.timestamp("last_sent_at").nullable();
            table.text("last_error").nullable();
            table.timestamps();
        })
        .await
}
