//! Where a table's lookups by key last found their row.
//!
//! A table of large rows makes a search expensive: every row it passes costs a cache line. Most
//! lookups repeat a recent one, so the slot that answered last is asked first. A hint has no
//! authority: the row in that slot must match by itself, and otherwise the whole table is
//! searched. The table therefore never has to tell this memory about a change. The keys of
//! matching rows must be unique, or a hint could name another row than a search would.

use core::cell::Cell;

/// More than the threads of a busy desktop, so that keys handed out in order rarely share a hint.
const HINTS: usize = 256;

pub struct SlotHints {
    slots: [Cell<u32>; HINTS],
}

impl Default for SlotHints {
    fn default() -> Self {
        Self::new()
    }
}

impl SlotHints {
    pub const fn new() -> Self {
        Self {
            slots: [const { Cell::new(0) }; HINTS],
        }
    }

    /// The slot below `len` whose row `matches`, which must hold for the row of `key` only.
    pub fn find(&self, key: u64, len: usize, matches: impl Fn(usize) -> bool) -> Option<usize> {
        let hint = &self.slots[(key % HINTS as u64) as usize];
        let last = hint.get() as usize;
        if last < len && matches(last) {
            return Some(last);
        }
        let found = (0..len).find(|&slot| matches(slot))?;
        if let Ok(slot) = u32::try_from(found) {
            hint.set(slot);
        }
        Some(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    struct Table {
        rows: Vec<Option<u64>>,
        hints: SlotHints,
        asked: Cell<usize>,
    }

    impl Table {
        fn new(rows: impl IntoIterator<Item = u64>) -> Self {
            Self {
                rows: rows.into_iter().map(Some).collect(),
                hints: SlotHints::new(),
                asked: Cell::new(0),
            }
        }

        fn find(&self, key: u64) -> (Option<usize>, usize) {
            self.asked.set(0);
            let found = self.hints.find(key, self.rows.len(), |slot| {
                self.asked.set(self.asked.get() + 1);
                self.rows[slot] == Some(key)
            });
            (found, self.asked.get())
        }
    }

    #[test]
    fn a_repeated_lookup_asks_one_row() {
        let table = Table::new(1000..1100);
        assert_eq!(table.find(1090).0, Some(90));
        assert_eq!(table.find(1090), (Some(90), 1));
    }

    #[test]
    fn a_desktop_of_threads_is_looked_up_without_searches() {
        // Badges and thread ids are handed out in order; a logged-on desktop has over a hundred.
        let table = Table::new(1000..1200);
        for key in 1000..1200 {
            table.find(key);
        }
        for key in 1000..1200 {
            assert_eq!(table.find(key), (Some(key as usize - 1000), 1));
        }
    }

    #[test]
    fn a_row_that_moved_or_left_is_never_answered_from_a_hint() {
        let mut table = Table::new(1000..1100);
        assert_eq!(table.find(1090).0, Some(90));
        table.rows[90] = Some(7);
        assert_eq!(table.find(1090).0, None);
        table.rows[3] = Some(1090);
        assert_eq!(table.find(1090).0, Some(3));
        assert_eq!(table.find(1090), (Some(3), 1));
        table.rows.truncate(2);
        assert_eq!(table.find(1090).0, None);
    }

    #[test]
    fn keys_that_share_a_hint_each_find_their_own_row() {
        let table = Table::new((0..200).map(|n| n * HINTS as u64));
        for n in 0..200 {
            assert_eq!(table.find(n * HINTS as u64).0, Some(n as usize));
        }
    }
}
