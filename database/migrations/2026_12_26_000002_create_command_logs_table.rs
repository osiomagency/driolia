use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("command_logs", |table| {
            table.id();
            table.foreign_id("server_id").constrained().cascade_on_delete();
            table.foreign_id("user_id").nullable().constrained().null_on_delete();
            table.text("command");
            table.integer("exit_code").nullable();
            table.boolean("timed_out").default(false);
            table.big_integer("duration_ms").nullable();
            table.text("output").nullable();
            table.timestamps();

            table.index(["server_id", "id"]);
        })
        .await
}
