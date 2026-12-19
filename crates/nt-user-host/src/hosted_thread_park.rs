//! Root-owned record of hosted threads parked on retained wait Replies.
//!
//! A badge supports diagnostics. The ordinary executor census requires the
//! exact process and thread activation so a reused badge cannot prove a park.

use crate::provider_logical_caller::ProviderLogicalCaller;
use alloc::vec::Vec;

#[derive(Clone, Copy)]
struct ThreadWaitPark {
    badge: u64,
    site: Option<&'static core::panic::Location<'static>>,
    caller: Option<ProviderLogicalCaller>,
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

    /// A fresh caller only proves a park for the same process and thread activation.
    pub fn contains_exact(&self, caller: Option<ProviderLogicalCaller>) -> bool {
        caller.is_some_and(|caller| self.entries.iter().any(|entry| {
            entry.site.is_some() && entry.badge == caller.badge() && entry.caller == Some(caller)
        }))
    }

    pub fn site(&self, badge: u64) -> Option<&'static core::panic::Location<'static>> {
        self.entries
            .iter()
            .find(|entry| entry.site.is_some() && entry.badge == badge)
            .and_then(|entry| entry.site)
    }

    pub fn park_with_caller(
        &mut self,
        badge: u64,
        caller: Option<ProviderLogicalCaller>,
        site: &'static core::panic::Location<'static>,
    ) {
        let caller = caller.filter(|caller| caller.badge() == badge);
        if let Some(slot) = self.entries.iter_mut()
            .find(|slot| slot.site.is_some() && slot.badge == badge)
        {
            if slot.caller != caller {
                slot.caller = caller;
                slot.site = Some(site);
            }
            return;
        }
        if let Some(slot) = self.entries.iter_mut().find(|slot| slot.site.is_none()) {
            *slot = ThreadWaitPark {
                badge,
                site: Some(site),
                caller,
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
            caller,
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
    use crate::process_identity::{ProcessGeneration, ProcessIdentity};
    use crate::provider_logical_caller::ProviderLogicalCaller;
    use crate::thread_binding::ThreadBinding;
    use nt_process::ProcessManager;

    #[track_caller]
    fn park(table: &mut ThreadWaitParkTable, badge: u64) {
        table.park_with_caller(badge, None, core::panic::Location::caller());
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
        assert!(core::mem::size_of::<ThreadWaitPark>() <= 128);
        let mut table = ThreadWaitParkTable::new();
        park(&mut table, u64::MAX - 1);
        assert!(table.contains(u64::MAX - 1));
        assert!(!table.contains(u64::MAX));
        park(&mut table, u64::MAX);
        assert_eq!(table.stats().0, 2);
        table.clear(u64::MAX - 1);
        assert!(table.contains(u64::MAX));
    }

    #[test]
    fn reused_badge_cannot_prove_another_thread_activation_is_parked() {
        let mut pm = ProcessManager::new();
        let pid = pm.create_process("park.exe", None, None);
        pm.create_thread(pid, 0x1000, 0, false).unwrap();
        let tid = pm.create_thread(pid, 0x1000, 0, false).unwrap();
        let binding = ThreadBinding {
            pi: 2,
            process: ProcessIdentity { pid, generation: ProcessGeneration::Hosted(3) },
            tid: u64::from(tid),
            badge: 41,
            role: (),
            tcb: 8,
            reservations: None,
        };
        let first = ProviderLogicalCaller::capture(binding, pm.thread_lifetime(tid).unwrap()).unwrap();
        let mut table = ThreadWaitParkTable::new();
        table.park_with_caller(first.badge(), Some(first), core::panic::Location::caller());
        assert!(table.contains_exact(Some(first)));

        pm.terminate_thread(tid, 0).unwrap();
        let plan = pm.prepare_thread_activation(tid, 0x2000, 0, false, 0x3000, 0, false).unwrap();
        pm.commit_thread_activation(plan).unwrap();
        let reused = ProviderLogicalCaller::capture(binding, pm.thread_lifetime(tid).unwrap()).unwrap();
        assert_ne!(first, reused);
        assert!(!table.contains_exact(Some(reused)));
        assert!(!table.contains_exact(None));
        table.park_with_caller(reused.badge(), Some(reused), core::panic::Location::caller());
        assert!(!table.contains_exact(Some(first)));
        assert!(table.contains_exact(Some(reused)));
        assert_eq!(table.stats().0, 1);
    }
}
