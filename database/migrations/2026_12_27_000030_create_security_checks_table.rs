use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("security_checks", |table| {
            table.id();
            table.foreign_id("server_id").unique().constrained().cascade_on_delete();
            // Those of the last check that ended well, which a failure leaves as they are.
            table.json("facts").nullable();
            table.timestamp("checked_at").nullable();
            table.timestamp("started_at").nullable();
            table.timestamp("ended_at").nullable();
            table.text("last_error").nullable();
            table.timestamps();
        })
        .await
}
