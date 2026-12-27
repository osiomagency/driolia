use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            // The accounts that already exist could do everything.
            table.string("role").default("admin");
            table.text("two_factor").nullable();
        })
        .await
}
