use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("passkeys", |table| {
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            table.string("name");
            // Up to 1023 bytes, written in base64url.
            table.string("credential_id").length(1400).unique();
            table.text("credential");
            table.string("rp_id");
            table.boolean("is_synced");
            table.timestamp("last_used_at").nullable();
            table.timestamps();
        })
        .await
}
