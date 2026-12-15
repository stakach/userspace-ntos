//! Root-owned record of hosted threads parked on retained wait Replies.
//!
//! A badge records the current wait state for diagnostics and the ordinary
//! executor census. It does not identify a physical caller across reuse.

use alloc::vec::Vec;

#[derive(Clone, Copy)]
struct ThreadWaitPark {
    badge: u64,
    site: Option<&'static core::panic::Location<'static>>,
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
        self.entries
            .iter()
            .any(|entry| entry.site.is_some() && entry.badge == badge)
    }

    pub fn site(&self, badge: u64) -> Option<&'static core::panic::Location<'static>> {
        self.entries
            .iter()
            .find(|entry| entry.site.is_some() && entry.badge == badge)
            .and_then(|entry| entry.site)
    }

    pub fn park(&mut self, badge: u64, site: &'static core::panic::Location<'static>) {
        if self.contains(badge) {
            return;
        }
        if let Some(slot) = self.entries.iter_mut().find(|slot| slot.site.is_none()) {
            *slot = ThreadWaitPark {
                badge,
                site: Some(site),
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
            badge,
            site: Some(site),
        });
    }

    pub fn clear(&mut self, badge: u64) {
        for slot in &mut self.entries {
            if slot.site.is_some() && slot.badge == badge {
                slot.site = None;
            }
        }
    }

    pub fn stats(&self) -> (usize, usize, usize, u64, u64) {
        (
            self.entries
                .iter()
                .filter(|entry| entry.site.is_some())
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
    use super::{ThreadWaitPark, ThreadWaitParkTable};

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

    #[test]
    fn distinct_upper_badges_do_not_share_a_park_record() {
        assert_eq!(
            core::mem::size_of::<ThreadWaitPark>(),
            2 * core::mem::size_of::<u64>()
        );
        let mut table = ThreadWaitParkTable::new();
        park(&mut table, u64::MAX - 1);
        assert!(table.contains(u64::MAX - 1));
        assert!(!table.contains(u64::MAX));
        park(&mut table, u64::MAX);
        assert_eq!(table.stats().0, 2);
        table.clear(u64::MAX - 1);
        assert!(table.contains(u64::MAX));
    }
}
