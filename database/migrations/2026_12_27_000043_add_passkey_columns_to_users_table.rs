use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            table.string("passkey_handle").nullable();
            table.boolean("only_passkeys").default(false);
            table.text("recovery_codes").nullable();
        })
        .await
}
