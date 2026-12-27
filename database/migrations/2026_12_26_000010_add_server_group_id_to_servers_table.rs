use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("servers", |table| {
            table.foreign_id("server_group_id").nullable().constrained().null_on_delete();
        })
        .await
}
