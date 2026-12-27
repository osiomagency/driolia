use laravel::auth::Authenticated;
use laravel::db;
use laravel::http::NoContent;
use laravel::model::update;
use laravel::prelude::*;

use crate::http::handlers::dashboards;
use crate::models::{Dashboard, User};
use crate::support::grid::{self, Cell};

/// Where a panel was dropped, in columns and rows.
#[laravel::input]
pub struct Place {
    id: i64,
    x: i64,
    y: i64,
    width: i64,
    height: i64,
}

/// Moves the panels to where they were dropped. Those that are not named stay as they are.
pub async fn update(
    dashboard: Dashboard,
    Authenticated(user): Authenticated<User>,
    request: Request,
) -> laravel::Result<NoContent> {
    dashboards::ensure_changeable(&dashboard, &user)?;
    let places: Vec<Place> = request.json()?;

    save(&dashboard, |cell| {
        places
            .iter()
            .find(|place| place.id == cell.id)
            .map_or(cell, |place| Cell {
                id: place.id,
                x: place.x,
                y: place.y,
                width: place.width,
                height: place.height,
            })
    })
    .await?;

    Ok(NoContent)
}

/// Closes the gaps that a panel leaves behind.
pub(super) async fn tidy(dashboard: &Dashboard) -> laravel::Result<()> {
    save(dashboard, |cell| cell).await
}

async fn save(dashboard: &Dashboard, place: impl Fn(Cell) -> Cell) -> laravel::Result<()> {
    let panels = dashboards::panels_of(dashboard).await?;
    let cells: Vec<_> = panels.iter().map(|panel| place(panel.cell())).collect();
    let cells = grid::arrange(&cells);

    db::transaction(async |_| {
        for mut panel in panels {
            let Some(cell) = cells.iter().find(|cell| cell.id == panel.id) else {
                continue;
            };

            if *cell != panel.cell() {
                update!(panel {
                    x: cell.x,
                    y: cell.y,
                    width: cell.width,
                    height: cell.height,
                })
                .await?;
            }
        }

        Ok(())
    })
    .await
}
