use std::net::IpAddr;

use laravel::axum::extract::FromRequestParts;
use laravel::axum::http::request::Parts;
use laravel::prelude::*;

use crate::support::{browser, networks};

/// The columns that hold what a visitor chose are short.
const MAX_LENGTH: usize = 255;

/// Where a request comes from. The address is the real one: only the proxies in PANEL_TRUSTED_PROXIES
/// can say that it is another.
#[derive(Clone, Debug)]
pub struct Visit {
    pub ip: IpAddr,
    /// What counts as one origin: an IPv4 address, or an IPv6 /64.
    pub network: String,
    pub user_agent: Option<String>,
}

/// In a handler of a page, `visit: Visit` gives that of the request, left there by `follow_session`.
impl<S: Send + Sync> FromRequestParts<S> for Visit {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> laravel::Result<Self> {
        parts.extensions.get::<Self>().cloned().or_abort(500)
    }
}

impl Visit {
    pub fn of(request: &Request) -> Self {
        Self {
            ip: networks::canonical(request.ip()),
            network: request.ip_network(),
            user_agent: request.header("user-agent").map(one_line),
        }
    }

    /// "Edge sur Windows".
    pub fn browser(&self) -> String {
        browser::describe(self.user_agent.as_deref())
    }
}

/// What a visitor sent, short and without what could break a line.
pub fn one_line(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .take(MAX_LENGTH)
        .collect()
}
