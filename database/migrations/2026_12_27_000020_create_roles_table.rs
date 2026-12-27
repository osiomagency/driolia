use laravel::db::Transaction;

/// In this order: the panel knows the roles it comes with by their id, 1 and 2.
const BUILT_IN_ROLES: [&str; 2] = ["Administrateur", "Lecture seule"];

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("roles", |table| {
            table.id();
            table.string("name").unique();
            table.json("permissions").default("[]");
            // Kept apart from the groups: a role whose groups are all gone must see nothing, not everything.
            table.boolean("is_limited").default(false);
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("role_server_group", |table| {
            table.id();
            table.foreign_id("role_id").constrained().cascade_on_delete();
            table.foreign_id("server_group_id").constrained().cascade_on_delete();
            table.unique(["role_id", "server_group_id"]);
        })
        .await?;

    for name in BUILT_IN_ROLES {
        tx.query("insert into roles (name, created_at, updated_at) values ($1, current_timestamp, current_timestamp)")
            .bind(name)
            .insert()
            .await?;
    }

    Ok(())
}
