use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("alert_rules", |table| {
            // Never set to null: the rule would then apply to every server.
            table.foreign_id("server_group_id").nullable().constrained().cascade_on_delete();
        })
        .await
}
