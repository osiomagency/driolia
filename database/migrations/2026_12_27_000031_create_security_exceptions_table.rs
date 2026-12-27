use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("security_exceptions", |table| {
            table.id();
            table.foreign_id("server_id").constrained().cascade_on_delete();
            table.string("point");
            table.string("title");
            table.json("subjects").default("[]");
            table.string("severity");
            table.text("reason");
            table.foreign_id("user_id").nullable().constrained().null_on_delete();
            table.timestamps();

            table.unique(["server_id", "point"]);
        })
        .await
}
