//! Lookup of a table's slots by the identity each slot was given last.
//!
//! The table keeps owning its slots and remains the authority on whether one is in use: a
//! retired slot keeps its row until the slot is given to another identity, so a table updates
//! this index in one place only, where it assigns a slot. A lookup result must therefore be
//! checked against the slot itself.

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

/// Slots in the order of their identities.
#[derive(Clone, Debug, Default)]
pub struct IdentityIndex<K> {
    rows: Vec<(K, usize)>,
}

impl<K: Copy + Ord> IdentityIndex<K> {
    pub const fn new() -> Self {
        Self { rows: Vec::new() }
    }

    fn position(&self, identity: K) -> Result<usize, usize> {
        self.rows.binary_search_by_key(&identity, |row| row.0)
    }

    /// The slot that was given to `identity` last.
    pub fn slot(&self, identity: K) -> Option<usize> {
        self.position(identity).ok().map(|row| self.rows[row].1)
    }

    /// Make room for one [`Self::assign`], before the table changes anything.
    pub fn try_reserve(&mut self) -> Result<(), TryReserveError> {
        self.rows.try_reserve(1)
    }

    /// Record that `slot` now belongs to `identity` instead of `previous`.
    pub fn assign(&mut self, previous: Option<K>, identity: K, slot: usize) {
        if let Some(previous) = previous {
            // The previous identity may have come back in another slot since.
            if let Ok(row) = self.position(previous) {
                if self.rows[row].1 == slot {
                    self.rows.remove(row);
                }
            }
        }
        match self.position(identity) {
            Ok(row) => self.rows[row].1 = slot,
            Err(row) => self.rows.insert(row, (identity, slot)),
        }
    }

    pub fn clear(&mut self) {
        self.rows.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slot_answers_to_its_last_identity_only() {
        let mut index = IdentityIndex::new();
        index.assign(None, 9, 0);
        index.assign(None, 4, 1);
        assert_eq!((index.slot(9), index.slot(4)), (Some(0), Some(1)));
        index.assign(Some(9), 7, 0);
        assert_eq!((index.slot(9), index.slot(7)), (None, Some(0)));
    }

    #[test]
    fn an_identity_that_came_back_survives_the_reuse_of_its_old_slot() {
        let mut index = IdentityIndex::new();
        index.assign(None, 9, 3);
        // 9 retired in slot 3 and was created again in slot 1.
        index.assign(None, 9, 1);
        assert_eq!(index.slot(9), Some(1));
        index.assign(Some(9), 5, 3);
        assert_eq!((index.slot(9), index.slot(5)), (Some(1), Some(3)));
    }

    #[test]
    fn a_slot_may_return_to_the_same_identity() {
        let mut index = IdentityIndex::new();
        index.assign(None, 9, 3);
        index.assign(Some(9), 9, 3);
        assert_eq!(index.slot(9), Some(3));
        index.clear();
        assert_eq!(index.slot(9), None);
    }
}
