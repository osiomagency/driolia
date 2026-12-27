use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("scheduled_commands", |table| {
            table.id();
            table.string("name");
            table.text("command");
            // Never set to null: the command would then run on every server.
            table.foreign_id("server_id").nullable().constrained().cascade_on_delete();
            table.foreign_id("server_group_id").nullable().constrained().cascade_on_delete();
            table.foreign_id("user_id").nullable().constrained().null_on_delete();
            table.string("frequency");
            table.string("time");
            table.integer("weekday").default(1);
            table.integer("month_day").default(1);
            table.boolean("is_enabled").default(true);
            table.timestamp("next_run_at").nullable();
            table.timestamp("last_run_at").nullable();
            table.timestamps();

            table.index(["is_enabled", "next_run_at"]);
        })
        .await
}
