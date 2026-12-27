use laravel::model::update;
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::invalid;

use crate::models::Server;

/// How long alerts can be silenced, in hours, with the name of each duration.
pub const DURATIONS: [(i64, &str); 4] = [(1, "1 heure"), (4, "4 heures"), (24, "1 jour"), (168, "7 jours")];

#[laravel::input]
#[validate(authenticated)]
pub struct StartMaintenance {
    #[validate(required)]
    hours: i64,
}

impl StartMaintenance {
    /// The name of the duration, when it is one of those offered.
    pub(super) fn duration(&self) -> laravel::Result<&'static str> {
        let Some((_, duration)) = DURATIONS.into_iter().find(|(hours, _)| *hours == self.hours) else {
            invalid!(hours => "Cette durée n'est pas proposée.");
        };

        Ok(duration)
    }

    pub(super) fn end(&self) -> Timestamp {
        laravel::now().timestamp() + self.hours.hours()
    }
}

/// Silence the alerts of a server for a while.
pub async fn store(mut server: Server, Valid(form): Valid<StartMaintenance>) -> laravel::Result<Redirect> {
    let duration = form.duration()?;

    update!(server {
        maintenance_until: form.end()
    })
    .await?;

    Ok(Redirect::back().with(
        "status",
        format!("Alertes de {} suspendues pendant {duration}.", server.name),
    ))
}

pub async fn destroy(mut server: Server) -> laravel::Result<Redirect> {
    update!(server {
        maintenance_until: None::<Timestamp>
    })
    .await?;

    Ok(Redirect::back().with(
        "status",
        format!("Les alertes de {} sont de nouveau envoyées.", server.name),
    ))
}
