use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use laravel::container::singleton;

/// How many terminals each account has open.
#[derive(Default)]
pub struct LiveTerminals {
    by_account: Arc<Mutex<HashMap<i64, usize>>>,
}

#[singleton]
async fn live_terminals() -> laravel::Result<LiveTerminals> {
    Ok(LiveTerminals::default())
}

/// The place of one terminal, given back when it is dropped.
pub struct Place {
    by_account: Arc<Mutex<HashMap<i64, usize>>>,
    user_id: i64,
}

impl LiveTerminals {
    /// None when the account already has this many.
    pub fn take_place(&self, user_id: i64, max: usize) -> Option<Place> {
        let mut by_account = self.by_account.lock().unwrap_or_else(PoisonError::into_inner);
        let open = by_account.entry(user_id).or_default();

        if *open >= max {
            return None;
        }

        *open += 1;

        Some(Place {
            by_account: Arc::clone(&self.by_account),
            user_id,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut by_account = self.by_account.lock().unwrap_or_else(PoisonError::into_inner);

        if let Some(open) = by_account.get_mut(&self.user_id) {
            *open -= 1;

            if *open == 0 {
                by_account.remove(&self.user_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_account_has_its_own_places_and_gets_them_back() {
        let terminals = LiveTerminals::default();
        let first = terminals.take_place(1, 2);
        let second = terminals.take_place(1, 2);

        assert!(first.is_some() && second.is_some());
        assert!(terminals.take_place(1, 2).is_none());
        assert!(terminals.take_place(2, 2).is_some());

        drop(first);

        assert!(terminals.take_place(1, 2).is_some());
    }
}
