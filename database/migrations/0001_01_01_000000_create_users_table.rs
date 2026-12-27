use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.string("email").unique();
            table.string("provider").nullable();
            table.string("provider_id").nullable();
            table.string("avatar").length(2048).nullable();
            table.timestamp("email_verified_at").nullable();
            table.string("password").nullable();
            table.remember_token();
            table.timestamp("last_login_at").nullable();
            table.timestamps();
        })
        .await
}
