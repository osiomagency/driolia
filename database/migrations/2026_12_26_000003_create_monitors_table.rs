use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("monitors", |table| {
            table.id();
            table.foreign_id("server_id").nullable().constrained().null_on_delete();
            table.string("name");
            table.string("type");
            table.string("target").length(2048);
            table.integer("expected_status").nullable();
            table.string("expected_text").nullable();
            table.boolean("is_enabled").default(true);
            table.string("status").default("pending");
            table.json("metrics").default("{}");
            table.text("last_error").nullable();
            table.timestamp("last_checked_at").nullable();
            table.timestamps();
        })
        .await
}
