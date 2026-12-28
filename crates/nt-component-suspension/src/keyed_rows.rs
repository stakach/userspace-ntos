//! Append-only rows that are found by a number.

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

const BUCKETS: usize = 256;
/// No further row. A table never gets near this many.
const END: u32 = u32::MAX;

/// Rows with one key each. A search follows only the rows whose keys share a bucket, and reads
/// just those with the key. Several rows may have the same key; the key only selects them, and
/// the caller compares what it has to.
///
/// A row's key is given once, so it must be a value that stays with the row. Rows cannot be
/// taken out: these are ledgers, whose finished rows remain as evidence.
pub struct KeyedRows<R> {
    links: Vec<Link>,
    rows: Vec<R>,
    /// The first and the last row of each bucket.
    buckets: [(u32, u32); BUCKETS],
}

/// A row's key, and the next row in its bucket.
#[derive(Clone, Copy)]
struct Link {
    key: u64,
    next: u32,
}

fn bucket(key: u64) -> usize {
    // Keys are capability slots: mostly close together, sometimes a fixed distance apart.
    (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as usize
}

impl<R> KeyedRows<R> {
    pub const fn new() -> Self {
        Self { links: Vec::new(), rows: Vec::new(), buckets: [(END, END); BUCKETS] }
    }

    pub fn try_reserve(&mut self, additional: usize) -> Result<(), TryReserveError> {
        self.links.try_reserve(additional)?;
        self.rows.try_reserve(additional)
    }

    pub fn push(&mut self, key: u64, row: R) {
        let index = u32::try_from(self.rows.len()).ok().filter(|index| *index != END)
            .expect("a ledger is far smaller than its index");
        let (first, last) = &mut self.buckets[bucket(key)];
        if *first == END {
            *first = index;
        } else {
            self.links[*last as usize].next = index;
        }
        *last = index;
        self.links.push(Link { key, next: END });
        self.rows.push(row);
    }

    /// The positions of the rows with this key, in the order they were added.
    pub fn positions(&self, key: u64) -> impl Iterator<Item = usize> + '_ {
        let mut next = self.buckets[bucket(key)].0;
        core::iter::from_fn(move || {
            while next != END {
                let index = next as usize;
                let link = self.links[index];
                next = link.next;
                if link.key == key {
                    return Some(index);
                }
            }
            None
        })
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

    #[test]
    fn many_keys_that_share_buckets_are_told_apart() {
        let mut rows = KeyedRows::new();
        // More keys than buckets, each three times, at the distances capability slots have.
        for round in 0..3 {
            for key in 0..700u64 {
                rows.push(0x14800 + key * 4, (key, round));
            }
        }
        for key in 0..700u64 {
            let found: Vec<_> = rows.with_key(0x14800 + key * 4).copied().collect();
            assert_eq!(found, [(key, 0), (key, 1), (key, 2)]);
            assert_eq!(rows.positions(0x14801 + key * 4).next(), None);
        }
    }
}
