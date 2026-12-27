use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("command_logs", |table| {
            table
                .foreign_id("scheduled_command_id")
                .nullable()
                .constrained()
                .null_on_delete();
        })
        .await
}
