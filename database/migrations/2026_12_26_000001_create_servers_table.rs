use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("servers", |table| {
            table.id();
            table.string("name");
            table.string("host").nullable();
            table.integer("port").default(22);
            table.string("username").default("root");
            table.text("private_key");
            table.text("public_key");
            table.text("host_key").nullable();
            table.string("connect_token").length(64).nullable().unique();
            table.string("status").default("pending").index();
            table.json("info").nullable();
            table.json("metrics").default("{}");
            table.json("counters").nullable();
            table.json("inventory").nullable();
            table.text("last_error").nullable();
            table.timestamp("last_seen_at").nullable();
            table.timestamp("last_checked_at").nullable();
            table.timestamp("inventoried_at").nullable();
            table.timestamp("last_sampled_at").nullable();
            table.timestamp("maintenance_until").nullable();
            table.timestamps();
        })
        .await
}
