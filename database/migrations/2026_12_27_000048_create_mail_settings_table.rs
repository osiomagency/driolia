use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("mail_settings", |table| {
            table.id();
            table.string("host");
            table.integer("port");
            table.string("encryption");
            table.string("username").nullable();
            table.text("password").nullable();
            table.string("from_address");
            table.string("from_name");
            table.timestamps();
        })
        .await
}
