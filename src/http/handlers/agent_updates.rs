//! The signed update of every agent.

use laravel::prelude::*;

use crate::services::agent::update;
use crate::support::rights::Rights;

pub async fn store(rights: Rights) -> laravel::Result<Redirect> {
    let status = match update::request_all(&rights).await? {
        0 => "Aucun agent à mettre à jour.".to_owned(),
        1 => "Mise à jour demandée pour 1 agent. Il la prend dans la minute.".to_owned(),
        count => format!("Mise à jour demandée pour {count} agents. Chacun la prend dans la minute."),
    };

    Ok(Redirect::back().with("status", status))
}
