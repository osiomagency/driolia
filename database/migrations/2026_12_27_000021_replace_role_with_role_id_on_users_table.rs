use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            table.foreign_id("role_id").nullable().constrained().restrict_on_delete();
        })
        .await?;

    // Whatever is not an administrator only looks.
    tx.query("update users set role_id = case when role = 'admin' then 1 else 2 end")
        .update()
        .await?;

    tx.schema()
        .alter("users", |table| {
            table.drop_column("role");
            table.foreign_id("role_id").change();
        })
        .await
}
