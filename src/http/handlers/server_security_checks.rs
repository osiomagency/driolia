use laravel::view::View;

use crate::http::pages::security_report;
use crate::models::Server;
use crate::services::security_audit;

/// The last result, without asking the server anything.
pub async fn index(server: Server) -> laravel::Result<View> {
    security_report::panel(&server, None, None).await
}

/// Check the server now.
pub async fn store(server: Server) -> laravel::Result<View> {
    if !security_audit::is_possible(&server) {
        let failure = format!(
            "{} n'accepte pas de commandes : il ne peut pas être contrôlé.",
            server.name
        );

        return security_report::panel(&server, None, Some(failure)).await;
    }

    let outcome = security_audit::run(&server).await?;

    security_report::panel_after(&server, outcome).await
}
