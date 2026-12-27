use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("problems", |table| {
            table.id();
            table.foreign_id("server_id").nullable().constrained().cascade_on_delete();
            table.foreign_id("monitor_id").nullable().constrained().cascade_on_delete();
            table.foreign_id("alert_rule_id").nullable().constrained().null_on_delete();
            table.string("name");
            table.string("metric_key").length(512);
            table.string("severity");
            table.string("state");
            table.string("operator");
            table.double("threshold");
            table.double("value");
            table.text("detail").nullable();
            table.timestamp("breached_since");
            table.timestamp("cleared_since").nullable();
            table.timestamp("opened_at").nullable();
            table.timestamp("resolved_at").nullable();
            table.timestamp("notified_at").nullable();
            table.timestamp("acknowledged_at").nullable();
            table.foreign_id("acknowledged_by").nullable().references("users").null_on_delete();
            table.text("note").nullable();
            table.timestamps();

            table.index(["state", "opened_at"]);
            table.index(["server_id", "state"]);
            table.index(["monitor_id", "state"]);
        })
        .await
}
