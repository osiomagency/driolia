use std::collections::BTreeSet;

use laravel::prelude::*;
use laravel::validation::{Field, RuleError, ValidationRule};
use laravel::view::View;
use serde::{Deserialize, Serialize};

use crate::http::pages::firewall_panel;
use crate::models::{Server, User};
use crate::services::firewall::{self, Endpoint, ReadFailure};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    Enable,
    Disable,
    Install,
}

/// "443/tcp"
struct EndpointName;

impl ValidationRule for EndpointName {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        match field.value.and_then(|value| value.as_str()).map(str::parse::<Endpoint>) {
            Some(Ok(_)) => Ok(()),
            _ => Err(field.reject("Ce port n'est pas valide.")),
        }
    }
}

#[laravel::input]
#[validate(authenticated)]
pub struct UpdateFirewall {
    #[validate(required)]
    action: FirewallAction,
    /// The ports to open before the firewall is turned on.
    #[validate(max_items(200), each(EndpointName))]
    #[serde(default)]
    open: Vec<String>,
}

pub async fn index(server: Server) -> laravel::Result<View> {
    firewall_panel::show(&server).await
}

/// Turn the firewall on or off, or install one.
pub async fn update(
    server: Server,
    Authenticated(user): Authenticated<User>,
    Valid(form): Valid<UpdateFirewall>,
) -> laravel::Result<View> {
    let reading = match firewall::read(&server).await? {
        Ok(reading) => reading,
        Err(ReadFailure::NoRights) => return firewall_panel::show(&server).await,
        Err(ReadFailure::Failed(failure)) => return firewall_panel::after(&server, Err(failure)).await,
    };

    let plan = match form.action {
        FirewallAction::Enable => {
            let open: BTreeSet<Endpoint> = form.open.iter().filter_map(|name| name.parse().ok()).collect();

            reading.enable(&open)
        }
        FirewallAction::Disable => reading.disable(),
        FirewallAction::Install => {
            let outcome = firewall::install(&server, &user, &reading).await?.map(|reading| {
                (
                    reading,
                    "ufw est installé. Choisis ce qui reste ouvert, puis active-le.".to_owned(),
                )
            });

            return firewall_panel::after(&server, outcome).await;
        }
    };
    let outcome = match plan {
        Ok(plan) => firewall::make(&server, &user, &plan)
            .await?
            .map(|reading| (reading, plan.notice)),
        Err(refusal) => Err(refusal),
    };

    firewall_panel::after(&server, outcome).await
}
