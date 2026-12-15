//! Root-owned keyed-event waiters. Native Reply transport remains with the executive.

use alloc::vec::Vec;
use nt_delay_execution::{Deadline, TimeSnapshot};

#[derive(Clone, Copy)]
pub struct KeyedWaiterRecord {
    pub key: u64,
    pub reply_cap: u64,
    pub tid: u64,
    pub deadline: Deadline,
}

impl KeyedWaiterRecord {
    const fn empty() -> Self {
        Self {
            key: u64::MAX,
            reply_cap: 0,
            tid: 0,
            deadline: Deadline::Infinite,
        }
    }

    fn is_live(self) -> bool {
        self.key != u64::MAX
    }
}

pub struct KeyedWaiterTable {
    entries: Vec<KeyedWaiterRecord>,
    allocation_failures: u64,
    store_failures: u64,
}

impl KeyedWaiterTable {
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

    fn reserve_slot(&mut self) -> Option<usize> {
        if let Some(index) = self.entries.iter().position(|entry| !entry.is_live()) {
            return Some(index);
        }
        if self.entries.len() == self.entries.capacity() {
            if self.entries.try_reserve(1).is_err() {
                self.allocation_failures = self.allocation_failures.saturating_add(1);
                self.store_failures = self.store_failures.saturating_add(1);
                return None;
            }
        }
        let index = self.entries.len();
        self.entries.push(KeyedWaiterRecord::empty());
        Some(index)
    }

    pub fn park(&mut self, record: KeyedWaiterRecord) -> bool {
        let Some(index) = self.reserve_slot() else {
            return false;
        };
        self.entries[index] = record;
        true
    }

    pub fn clear_slot(&mut self, slot: usize) {
        if let Some(entry) = self.entries.get_mut(slot) {
            *entry = KeyedWaiterRecord::empty();
        }
    }

    pub fn record(&self, slot: usize) -> Option<KeyedWaiterRecord> {
        self.entries
            .get(slot)
            .copied()
            .filter(|entry| entry.is_live())
    }

    pub fn find_key(&self, key: u64) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.is_live() && entry.key == key)
    }

    pub fn next_deadline(&self, now: TimeSnapshot) -> Option<u64> {
        self.entries
            .iter()
            .copied()
            .filter(|entry| entry.is_live())
            .filter_map(|entry| entry.deadline.monotonic_target(now))
            .min()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn stats(&self) -> (usize, usize, usize, u64, u64) {
        (
            self.entries.iter().filter(|entry| entry.is_live()).count(),
            self.entries.len(),
            self.entries.capacity(),
            self.allocation_failures,
            self.store_failures,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyedWaiterRecord, KeyedWaiterTable};
    use nt_delay_execution::{Deadline, TimeSnapshot};

    fn record(key: u64, deadline: Deadline) -> KeyedWaiterRecord {
        KeyedWaiterRecord {
            key,
            reply_cap: key + 100,
            tid: key + 200,
            deadline,
        }
    }

    #[test]
    fn cleared_slot_is_reused_without_changing_key_order() {
        let mut table = KeyedWaiterTable::new();
        assert!(table.reset(2));
        assert!(table.park(record(7, Deadline::Infinite)));
        assert!(table.park(record(7, Deadline::Infinite)));
        assert_eq!(table.find_key(7), Some(0));
        table.clear_slot(0);
        assert_eq!(table.find_key(7), Some(1));
        assert!(table.park(record(9, Deadline::Infinite)));
        assert_eq!(table.find_key(9), Some(0));
        assert_eq!(table.stats().0, 2);
        assert_eq!(table.len(), 2);
        assert_eq!(table.record(0).unwrap().reply_cap, 109);
    }

    #[test]
    fn earliest_live_deadline_ignores_empty_and_infinite_slots() {
        let mut table = KeyedWaiterTable::new();
        let now = TimeSnapshot {
            monotonic_100ns: 10,
            system_time_100ns: 100,
            clock_generation: 0,
        };
        assert!(table.park(record(1, Deadline::Infinite)));
        assert!(table.park(record(
            2,
            Deadline::Relative {
                monotonic_100ns: 80
            }
        )));
        assert!(table.park(record(
            3,
            Deadline::Absolute {
                system_time_100ns: 130
            }
        )));
        assert_eq!(table.next_deadline(now), Some(40));
        table.clear_slot(2);
        assert_eq!(table.next_deadline(now), Some(80));
        table.clear_slot(1);
        assert_eq!(table.next_deadline(now), None);
    }
}
