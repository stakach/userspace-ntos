//! Append-only rows that are found by a number.

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

/// Rows with one key each, kept side by side. A search reads the keys and then only the rows
/// whose key fits, instead of one cache line or more of every row. Several rows may have the
/// same key; the key only selects them, and the caller compares what it has to.
///
/// A row's key is given once, so it must be a value that stays with the row. Rows cannot be
/// taken out: these are ledgers, whose finished rows remain as evidence.
pub struct KeyedRows<R> {
    keys: Vec<u64>,
    rows: Vec<R>,
}

impl<R> KeyedRows<R> {
    pub const fn new() -> Self {
        Self { keys: Vec::new(), rows: Vec::new() }
    }

    pub fn try_reserve(&mut self, additional: usize) -> Result<(), TryReserveError> {
        self.keys.try_reserve(additional)?;
        self.rows.try_reserve(additional)
    }

    pub fn push(&mut self, key: u64, row: R) {
        self.keys.push(key);
        self.rows.push(row);
    }

    /// The positions of the rows with this key, in the order they were added.
    pub fn positions(&self, key: u64) -> impl Iterator<Item = usize> + '_ {
        self.keys
            .iter()
            .enumerate()
            .filter(move |(_, row)| **row == key)
            .map(|(index, _)| index)
    }

    pub fn with_key(&self, key: u64) -> impl Iterator<Item = &R> {
        self.positions(key).map(|index| &self.rows[index])
    }
}

impl<R> Default for KeyedRows<R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R> Deref for KeyedRows<R> {
    type Target = [R];

    fn deref(&self) -> &[R] {
        &self.rows
    }
}

impl<R> DerefMut for KeyedRows<R> {
    fn deref_mut(&mut self) -> &mut [R] {
        &mut self.rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_selects_all_its_rows_in_order() {
        let mut rows = KeyedRows::new();
        for (key, row) in [(7, 'a'), (9, 'b'), (7, 'c'), (0, 'd')] {
            rows.try_reserve(1).unwrap();
            rows.push(key, row);
        }
        assert!(rows.with_key(7).eq(&['a', 'c']));
        assert!(rows.positions(9).eq([1]));
        assert!(rows.with_key(0).eq(&['d']));
        assert_eq!(rows.with_key(8).next(), None);
    }

    #[test]
    fn a_changed_row_keeps_its_key() {
        let mut rows = KeyedRows::default();
        rows.push(7, 'a');
        rows[0] = 'z';
        rows.iter_mut().for_each(|row| *row = row.to_ascii_uppercase());
        assert_eq!((rows.len(), rows.with_key(7).next()), (1, Some(&'Z')));
    }
}
