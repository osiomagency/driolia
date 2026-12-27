use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("agent_jobs", |table| {
            table.id();
            table.foreign_id("server_id").constrained().cascade_on_delete();
            table.text("command");
            table.boolean("is_long");
            table.integer("timeout_seconds");
            table.string("state").default("waiting");
            table.integer("exit_code").nullable();
            table.boolean("timed_out").default(false);
            table.timestamp("expires_at");
            table.timestamp("reported_at").nullable();
            table.timestamps();

            table.index(["server_id", "state"]);
            table.index(["expires_at"]);
        })
        .await?;

    tx.schema()
        .create("agent_job_outputs", |table| {
            table.id();
            table.foreign_id("agent_job_id").constrained().cascade_on_delete();
            // Where this piece starts in the whole output, in bytes: the same piece sent twice is kept once.
            table.big_integer("position");
            table.binary("content");

            table.unique(["agent_job_id", "position"]);
        })
        .await
}
