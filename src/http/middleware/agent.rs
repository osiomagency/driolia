use laravel::cache;
use laravel::http::{Next, middleware};
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};

use crate::services::agent::keys;

/// Far more than an agent needs, even with a dozen commands that print without a pause.
const MAX_REQUESTS_PER_MINUTE: i64 = 1200;

/// Lets in the agents, which prove who they are with their key. The handler finds the `ServerAgent`
/// in the extensions of the request.
#[middleware]
pub async fn identify_agent(mut request: Request, next: Next) -> laravel::Result<Response> {
    let agent = match request.bearer_token() {
        Some(key) => keys::owner(key).await?,
        None => None,
    };

    let Some(agent) = agent else {
        // Only the refusals count: whoever shares the address of an agent cannot cut it off.
        rate_limit::attempt(
            &format!("agent-refusals:{}", request.ip_network()),
            Limit::per_minute(60),
        )
        .await??;

        return Ok((StatusCode::UNAUTHORIZED, "Clé refusée.\n").into_response());
    };

    if !allows(&format!("requests:{}", agent.id), MAX_REQUESTS_PER_MINUTE).await? {
        return Ok((StatusCode::TOO_MANY_REQUESTS, "Trop de requêtes.\n").into_response());
    }

    request.extensions_mut().insert(agent);

    Ok(next.run(request).await)
}

/// Counted in the memory of the web server, the only process that agents talk to: the ordinary
/// limits would write to the database several times a second.
pub async fn allows(name: &str, max_per_minute: i64) -> laravel::Result<bool> {
    let minute = laravel::now().timestamp().as_second() / 60;
    let count = cache::store("memory")?
        .increment_or_add(&format!("agent:{name}:{minute}"), 1, 2.minutes())
        .await?;

    Ok(count <= max_per_minute)
}
