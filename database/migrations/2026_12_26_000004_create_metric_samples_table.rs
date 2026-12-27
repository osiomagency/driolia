use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("metric_samples", |table| {
            table.id();
            table.foreign_id("server_id").nullable().constrained().cascade_on_delete();
            table.foreign_id("monitor_id").nullable().constrained().cascade_on_delete();
            table.integer("resolution");
            table.timestamp("recorded_at");
            table.json("readings");

            table.index(["server_id", "resolution", "recorded_at"]);
            table.index(["monitor_id", "resolution", "recorded_at"]);
            table.index(["resolution", "recorded_at"]);
        })
        .await
}
