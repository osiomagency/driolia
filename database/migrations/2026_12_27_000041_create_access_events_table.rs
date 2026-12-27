use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("access_events", |table| {
            table.id();
            table.foreign_id("user_id").nullable().constrained().null_on_delete();
            table.string("email").nullable();
            table.string("kind");
            table.string("detail").nullable();
            table.string("ip").length(45).nullable();
            table.string("user_agent").nullable();
            table.timestamp("created_at");
            table.index(["user_id", "created_at"]);
            table.index("created_at");
        })
        .await
}
