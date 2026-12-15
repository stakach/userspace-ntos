//! Root-owned record of hosted threads parked on retained wait Replies.
//!
//! A badge records the current wait state for diagnostics and the ordinary
//! executor census. It does not identify a physical caller across reuse.

use alloc::vec::Vec;

#[derive(Clone, Copy)]
struct ThreadWaitPark {
    badge_plus_one: u64,
    site: &'static core::panic::Location<'static>,
}

pub struct ThreadWaitParkTable {
    entries: Vec<ThreadWaitPark>,
    allocation_failures: u64,
    store_failures: u64,
}

impl ThreadWaitParkTable {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            allocation_failures: 0,
            store_failures: 0,
        }
    }

    pub fn reset(&mut self, initial_reserve: usize) -> bool {
        self.entries.clear();
        if self.entries.capacity() < initial_reserve
            && self.entries.try_reserve(initial_reserve).is_err()
        {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            return false;
        }
        true
    }

    pub fn contains(&self, badge: u64) -> bool {
        let needle = badge.saturating_add(1);
        needle != 0
            && self
                .entries
                .iter()
                .any(|entry| entry.badge_plus_one == needle)
    }

    pub fn site(&self, badge: u64) -> Option<&'static core::panic::Location<'static>> {
        let needle = badge.checked_add(1)?;
        self.entries
            .iter()
            .find(|entry| entry.badge_plus_one == needle)
            .map(|entry| entry.site)
    }

    pub fn park(&mut self, badge: u64, site: &'static core::panic::Location<'static>) {
        let encoded = badge.saturating_add(1);
        if encoded == 0 || self.contains(badge) {
            return;
        }
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|slot| slot.badge_plus_one == 0)
        {
            *slot = ThreadWaitPark {
                badge_plus_one: encoded,
                site,
            };
            return;
        }
        if self.entries.len() == self.entries.capacity() {
            if self.entries.try_reserve(1).is_err() {
                self.allocation_failures = self.allocation_failures.saturating_add(1);
                self.store_failures = self.store_failures.saturating_add(1);
                return;
            }
        }
        self.entries.push(ThreadWaitPark {
            badge_plus_one: encoded,
            site,
        });
    }

    pub fn clear(&mut self, badge: u64) {
        let encoded = badge.saturating_add(1);
        if encoded == 0 {
            return;
        }
        for slot in &mut self.entries {
            if slot.badge_plus_one == encoded {
                slot.badge_plus_one = 0;
            }
        }
    }

    pub fn stats(&self) -> (usize, usize, usize, u64, u64) {
        (
            self.entries
                .iter()
                .filter(|entry| entry.badge_plus_one != 0)
                .count(),
            self.entries.len(),
            self.entries.capacity(),
            self.allocation_failures,
            self.store_failures,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::ThreadWaitParkTable;

    #[track_caller]
    fn park(table: &mut ThreadWaitParkTable, badge: u64) {
        table.park(badge, core::panic::Location::caller());
    }

    #[test]
    fn duplicate_park_retains_first_site_and_clear_reuses_slot() {
        let mut table = ThreadWaitParkTable::new();
        assert!(table.reset(2));
        park(&mut table, 41);
        let first_site = table.site(41).unwrap();
        park(&mut table, 41);
        assert_eq!(table.stats().0, 1);
        assert!(core::ptr::eq(table.site(41).unwrap(), first_site));
        table.clear(41);
        assert!(!table.contains(41));
        park(&mut table, 42);
        assert_eq!(table.stats().0, 1);
        assert_eq!(table.stats().1, 1);
        assert!(table.reset(2));
        assert_eq!(table.stats().0, 0);
    }
}
