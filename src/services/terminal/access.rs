use laravel::config::session::Driver;
use laravel::db::{self, Builder, col, values};
use laravel::session::Session;

use crate::models::{Connection, Permission, Server, User};
use crate::services::command_guard::CommandLimits;
use crate::services::{panel_access, session_rules};
use crate::support::rights::Rights;

/// What gives the right to a terminal, asked again for as long as it is open: the middleware only saw
/// the request that opened it.
pub struct Access {
    user_id: i64,
    session_id: String,
    server_id: i64,
    limits: CommandLimits,
}

impl Access {
    pub fn new(user: &User, session: &Session, server: &Server, rights: &Rights) -> Self {
        Self {
            user_id: user.id,
            session_id: session.id(),
            server_id: server.id,
            limits: rights.command_limits(),
        }
    }

    pub fn limits(&self) -> &CommandLimits {
        &self.limits
    }

    /// Why the terminal must be closed, or None when nothing changed.
    ///
    /// Typing in a terminal sends no request, so `is_in_use` is what keeps the session of the panel alive.
    pub async fn refusal(&self, is_in_use: bool) -> laravel::Result<Option<String>> {
        if !self.session_is_open(is_in_use).await? {
            return Ok(Some("Tu n'es plus connecté au panel.".to_owned()));
        }

        let Some(user) = User::find(self.user_id).await?.filter(panel_access::still_allows) else {
            return Ok(Some("Ce compte n'est plus autorisé à utiliser le panel.".to_owned()));
        };
        let rights = Rights::read(user.role_id).await?;

        if let Some(missing) = rights.refusal(&[Permission::RunCommands]) {
            return Ok(Some(missing));
        }

        if rights.command_limits() != self.limits {
            return Ok(Some(
                "Les commandes permises à ton rôle ont changé. Ouvre une nouvelle session.".to_owned(),
            ));
        }

        let is_within_reach = Server::query()
            .filter(Server::id.eq(self.server_id))
            .filter(Server::connection.eq(Connection::Ssh))
            .filter(rights.servers())
            .exists()
            .await?;

        Ok((!is_within_reach).then(|| "Tu n'as plus accès à ce serveur.".to_owned()))
    }

    /// The other drivers cannot be asked about a session outside of its requests. The panel comes with this one.
    async fn session_is_open(&self, is_in_use: bool) -> laravel::Result<bool> {
        let config = &laravel::config().session;

        if config.driver != Driver::Database {
            return Ok(true);
        }

        let now = laravel::now().timestamp();
        let session = sessions(config)
            .filter(col("id").eq(&self.session_id))
            .filter(col("user_id").eq(self.user_id))
            .filter(col("last_activity").ge(session_rules::idle_since().await?));

        if is_in_use {
            Ok(session.update(values! { last_activity: now }).await? > 0)
        } else {
            session.exists().await
        }
    }
}

fn sessions(config: &laravel::config::session::Session) -> Builder {
    let sessions = db::table(config.table.as_str());

    match &config.connection {
        Some(name) => sessions.connection(name),
        None => sessions,
    }
}
