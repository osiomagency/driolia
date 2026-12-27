use laravel::prelude::*;
use laravel::validation::{Field, InvalidInput, RuleError, ValidationError, ValidationRule};
use laravel::view::View;
use serde::{Deserialize, Serialize};

use crate::http::pages::firewall_panel;
use crate::models::{Server, User};
use crate::services::firewall::{self, Network, Plan, Ports, Protocol, ReadFailure, Reading};

const BAD_PORTS: &str = "Écris un port de 1 à 65535, ou une plage comme 60000-61000.";
const BAD_NETWORK: &str = "Écris une adresse IP ou une plage, par exemple 203.0.113.4 ou 203.0.113.0/24.";

/// The two dialogs of the tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Open,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum PortProtocol {
    Tcp,
    Udp,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    Everyone,
    Address,
}

struct PortNumbers;

impl ValidationRule for PortNumbers {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        match field.value.and_then(|value| value.as_str()).map(str::parse::<Ports>) {
            Some(Ok(_)) => Ok(()),
            _ => Err(field.reject(BAD_PORTS)),
        }
    }
}

struct NetworkAddress;

impl ValidationRule for NetworkAddress {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        match field.value.and_then(|value| value.as_str()).map(str::parse::<Network>) {
            Some(Ok(network)) if network.is_everywhere() => Err(field.reject("Cette plage couvre tout Internet.")),
            Some(Ok(_)) => Ok(()),
            _ => Err(field.reject(BAD_NETWORK)),
        }
    }
}

/// ufw writes the comment on one line of its files.
struct OneLine;

impl ValidationRule for OneLine {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        match field.value.and_then(|value| value.as_str()) {
            Some(text) if text.chars().any(char::is_control) => {
                Err(field.reject("Le commentaire tient sur une ligne."))
            }
            _ => Ok(()),
        }
    }
}

#[laravel::input]
#[validate(authenticated)]
struct NewRule {
    #[validate(required)]
    kind: RuleKind,
}

#[laravel::input]
#[validate(authenticated)]
struct OpenPorts {
    #[validate(bail, required.message("Écris un port de 1 à 65535, ou une plage comme 60000-61000."), PortNumbers)]
    port: String,
    #[validate(required)]
    protocol: PortProtocol,
    #[validate(required)]
    audience: Audience,
    #[validate(bail, required_if(audience, Audience::Address).message("Écris l'adresse ou la plage à qui ouvrir ce port."), NetworkAddress)]
    source: Option<String>,
    #[validate(max_length(100).message("Le commentaire ne peut pas dépasser 100 caractères."), OneLine)]
    comment: Option<String>,
}

#[laravel::input]
#[validate(authenticated)]
struct BlockAddress {
    #[validate(bail, required.message("Écris une adresse IP ou une plage, par exemple 203.0.113.4 ou 203.0.113.0/24."), NetworkAddress)]
    address: String,
    #[validate(max_length(100).message("Le commentaire ne peut pas dépasser 100 caractères."), OneLine)]
    comment: Option<String>,
}

#[laravel::input]
#[validate(authenticated)]
pub struct RemoveRule {
    #[validate(required, max_length(500))]
    rule: String,
}

/// Open ports or block an address. What is wrong is said in the dialog it was typed in.
pub async fn store(
    server: Server,
    Authenticated(user): Authenticated<User>,
    request: Request,
) -> laravel::Result<Response> {
    let kind = request.validate::<NewRule>().await?.kind;
    let wanted = match kind {
        RuleKind::Open => request.validate::<OpenPorts>().await.map(Wanted::from),
        RuleKind::Block => request.validate::<BlockAddress>().await.map(Wanted::from),
    };
    let wanted = match wanted {
        Ok(wanted) => wanted,
        Err(ValidationError::Invalid(errors)) => return Ok(refused(&server, &request, kind, errors)),
        Err(ValidationError::Failed(error)) => return Err(error),
    };
    let reading = match firewall::read(&server).await? {
        Ok(reading) => reading,
        Err(failure) => return unread(&server, failure).await,
    };
    let plan = match wanted.plan(&reading) {
        Ok(plan) => plan,
        Err(refusal) => {
            let mut errors = InvalidInput::new();

            errors.add(
                match kind {
                    RuleKind::Open => "port",
                    RuleKind::Block => "address",
                },
                refusal,
            );

            return Ok(refused(&server, &request, kind, errors));
        }
    };

    make(&server, &user, plan).await
}

pub async fn destroy(
    server: Server,
    Authenticated(user): Authenticated<User>,
    Valid(form): Valid<RemoveRule>,
) -> laravel::Result<Response> {
    let reading = match firewall::read(&server).await? {
        Ok(reading) => reading,
        Err(failure) => return unread(&server, failure).await,
    };

    match reading.remove(&form.rule) {
        Ok(plan) => make(&server, &user, plan).await,
        Err(refusal) => Ok(firewall_panel::after(&server, Err(refusal)).await?.into_response()),
    }
}

async fn make(server: &Server, user: &User, plan: Plan) -> laravel::Result<Response> {
    let outcome = firewall::make(server, user, &plan)
        .await?
        .map(|reading| (reading, plan.notice));

    Ok(firewall_panel::after(server, outcome).await?.into_response())
}

async fn unread(server: &Server, failure: ReadFailure) -> laravel::Result<Response> {
    let page = match failure {
        ReadFailure::NoRights => firewall_panel::show(server).await?,
        ReadFailure::Failed(failure) => firewall_panel::after(server, Err(failure)).await?,
    };

    Ok(page.into_response())
}

/// The form alone, with its errors, back in its dialog.
fn refused(server: &Server, request: &Request, kind: RuleKind, errors: InvalidInput) -> Response {
    let (form, target): (&str, &str) = match kind {
        RuleKind::Open => ("servers.partials.firewall-open-form", "#open-port-form"),
        RuleKind::Block => ("servers.partials.firewall-block-form", "#block-address-form"),
    };
    let form: View = view(form, data! { server_id => server.id });

    form.with_errors(errors)
        .with_input(request)
        .with_status(StatusCode::UNPROCESSABLE_ENTITY)
        .with_header("HX-Retarget", target)
        .with_header("HX-Reswap", "outerHTML")
        .into_response()
}

/// What a valid form asks for.
enum Wanted {
    Open {
        ports: Option<Ports>,
        protocol: Protocol,
        source: Option<Network>,
        is_for_everyone: bool,
        comment: Option<String>,
    },
    Block {
        network: Option<Network>,
        comment: Option<String>,
    },
}

impl From<OpenPorts> for Wanted {
    fn from(form: OpenPorts) -> Self {
        let is_for_everyone = form.audience == Audience::Everyone;

        Self::Open {
            ports: form.port.parse().ok(),
            protocol: match form.protocol {
                PortProtocol::Tcp => Protocol::Tcp,
                PortProtocol::Udp => Protocol::Udp,
                PortProtocol::Both => Protocol::Any,
            },
            source: form
                .source
                .filter(|_| !is_for_everyone)
                .and_then(|source| source.parse().ok()),
            is_for_everyone,
            comment: form.comment,
        }
    }
}

impl From<BlockAddress> for Wanted {
    fn from(form: BlockAddress) -> Self {
        Self::Block {
            network: form.address.parse().ok(),
            comment: form.comment,
        }
    }
}

impl Wanted {
    fn plan(&self, reading: &Reading) -> Result<Plan, String> {
        match self {
            Self::Open {
                ports,
                protocol,
                source,
                is_for_everyone,
                comment,
            } => {
                let ports = ports.ok_or(BAD_PORTS)?;

                // Never open to everyone what was meant for one address.
                if source.is_none() && !is_for_everyone {
                    return Err(BAD_NETWORK.to_owned());
                }

                reading.open(
                    ports,
                    protocol.clone(),
                    source.map(Network::normalized),
                    comment.as_deref(),
                )
            }
            Self::Block { network, comment } => reading.block(network.ok_or(BAD_NETWORK)?, comment.as_deref()),
        }
    }
}
