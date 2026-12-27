use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("access_rules", |table| {
            table.id();
            table.string("sign_in").default("password");
            table.integer("idle_minutes").default(720);
            table.json("allowed_networks").default("[]");
            table.boolean("warns_of_new_devices").default(true);
            table.timestamps();
        })
        .await
}
