use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("dashboards", |table| {
            table.id();
            // A shared dashboard outlives its author.
            table.foreign_id("user_id").nullable().constrained().null_on_delete();
            table.string("name");
            table.boolean("is_shared").default(false);
            table.string("range").default("24h");
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("dashboard_panels", |table| {
            table.id();
            table.foreign_id("dashboard_id").constrained().cascade_on_delete();
            table.string("kind");
            table.string("title").nullable();
            table.json("settings").default("{}");
            table.integer("x");
            table.integer("y");
            table.integer("width");
            table.integer("height");
            table.timestamps();
        })
        .await
}
