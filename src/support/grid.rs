//! Where the panels of a dashboard go. resources/js/dashboard.js arranges them the same way while one is dragged.

use serde::Serialize;

pub const COLUMNS: i64 = 12;

const MIN_WIDTH: i64 = 2;
const MIN_HEIGHT: i64 = 2;
const MAX_HEIGHT: i64 = 12;

/// The place of a panel, in columns and rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Cell {
    pub id: i64,
    pub x: i64,
    pub y: i64,
    pub width: i64,
    pub height: i64,
}

impl Cell {
    fn overlaps(&self, other: &Self) -> bool {
        self.x < other.x + other.width
            && other.x < self.x + self.width
            && self.y < other.y + other.height
            && other.y < self.y + self.height
    }

    fn within_bounds(mut self) -> Self {
        self.width = self.width.clamp(MIN_WIDTH, COLUMNS);
        self.height = self.height.clamp(MIN_HEIGHT, MAX_HEIGHT);
        self.x = self.x.clamp(0, COLUMNS - self.width);
        self.y = self.y.max(0);

        self
    }
}

/// Every cell within the grid, none over another, and no empty row left above one that could move up.
pub fn arrange(cells: &[Cell]) -> Vec<Cell> {
    let mut cells: Vec<_> = cells.iter().map(|cell| cell.within_bounds()).collect();
    cells.sort_by_key(|cell| (cell.y, cell.x));

    let mut placed: Vec<Cell> = Vec::with_capacity(cells.len());

    for mut cell in cells {
        // Never further down than right under everything else: a huge number would take ages to climb.
        cell.y = cell.y.min(bottom(&placed));

        while cell.y > 0 && is_free(&Cell { y: cell.y - 1, ..cell }, &placed) {
            cell.y -= 1;
        }

        while !is_free(&cell, &placed) {
            cell.y += 1;
        }

        placed.push(cell);
    }

    placed
}

/// The first place, from the top, where a panel of this size fits.
pub fn first_free(cells: &[Cell], (width, height): (i64, i64)) -> Cell {
    let bottom = bottom(cells);

    (0..=bottom)
        .flat_map(|y| (0..=COLUMNS - width).map(move |x| (x, y)))
        .map(|(x, y)| Cell {
            id: 0,
            x,
            y,
            width,
            height,
        })
        .find(|cell| is_free(cell, cells))
        .expect("there is always room under the last panel")
}

fn is_free(cell: &Cell, others: &[Cell]) -> bool {
    !others.iter().any(|other| cell.overlaps(other))
}

fn bottom(cells: &[Cell]) -> i64 {
    cells.iter().map(|cell| cell.y + cell.height).max().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(id: i64, x: i64, y: i64, width: i64, height: i64) -> Cell {
        Cell {
            id,
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn panels_never_overlap_and_climb_as_high_as_they_can() {
        let cells = [cell(1, 0, 0, 6, 4), cell(2, 3, 2, 6, 4), cell(3, 9, 40, 3, 2)];

        assert_eq!(
            arrange(&cells),
            [cell(1, 0, 0, 6, 4), cell(2, 3, 4, 6, 4), cell(3, 9, 0, 3, 2)]
        );
    }

    #[test]
    fn panels_stay_within_the_grid() {
        let cells = [cell(1, 11, -5, 6, 90), cell(2, -3, i64::MAX / 2, 0, 0)];

        assert_eq!(arrange(&cells), [cell(1, 6, 0, 6, 12), cell(2, 0, 0, 2, 2)]);
    }

    #[test]
    fn a_new_panel_takes_the_first_place_where_it_fits() {
        let cells = [cell(1, 0, 0, 6, 4), cell(2, 9, 0, 3, 2)];

        assert_eq!(first_free(&cells, (3, 2)), cell(0, 6, 0, 3, 2));
        assert_eq!(first_free(&cells, (6, 4)), cell(0, 6, 2, 6, 4));
        assert_eq!(first_free(&cells, (12, 2)), cell(0, 0, 4, 12, 2));
        assert_eq!(first_free(&[], (4, 4)), cell(0, 0, 0, 4, 4));
    }
}
